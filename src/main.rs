use std::{env, ffi::OsStr, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if parse(&args).is_some() {
        eprintln!("xfer: unpublished: file transfer is unavailable in this build");
        return ExitCode::from(8);
    }
    eprintln!(
        "xfer: unpublished: usage: xfer push [OPTIONS] LOCAL HOST:FILE | xfer pull [OPTIONS] HOST:FILE LOCAL\nOPTIONS: --dry-run --transport auto|ssh|quic --hash blake3:HEX"
    );
    ExitCode::from(2)
}

#[derive(Debug, PartialEq)]
enum Transport {
    Auto,
    Ssh,
    Quic,
}

#[derive(Debug, PartialEq)]
struct Options {
    dry_run: bool,
    transport: Transport,
    expected: Option<[u8; 32]>,
}

fn parse(args: &[std::ffi::OsString]) -> Option<Options> {
    let (command, mut rest) = args.split_first()?;
    let mut dry_run = false;
    let mut transport = None;
    let mut expected = None;
    while rest.len() > 2 {
        let (flag, tail) = rest.split_first()?;
        rest = tail;
        match flag.to_str()? {
            "--dry-run" if !dry_run => dry_run = true,
            "--transport" if transport.is_none() => {
                let (value, tail) = rest.split_first()?;
                transport = Some(match value.to_str()? {
                    "auto" => Transport::Auto,
                    "ssh" => Transport::Ssh,
                    "quic" => Transport::Quic,
                    _ => return None,
                });
                rest = tail;
            }
            "--hash" if expected.is_none() => {
                let (value, tail) = rest.split_first()?;
                expected = Some(parse_hash(value.to_str()?)?);
                rest = tail;
            }
            _ => return None,
        }
    }
    let [source, destination] = rest else {
        return None;
    };
    match command.to_str()? {
        "push" if local(source) && remote(destination) => (),
        "pull" if remote(source) && local(destination) => (),
        _ => return None,
    }
    Some(Options {
        dry_run,
        transport: transport.unwrap_or(Transport::Auto),
        expected,
    })
}

fn parse_hash(value: &str) -> Option<[u8; 32]> {
    let hex = value.strip_prefix("blake3:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(digest)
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
        && valid_alias(alias)
        && name.split('/').all(portable_component)
}

fn valid_alias(alias: &str) -> bool {
    !alias.starts_with('-')
        && alias.bytes().any(|b| b.is_ascii_alphanumeric())
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

// Lexical checks only. The agent must still resolve beneath its trusted root.
fn portable_component(component: &str) -> bool {
    if component.is_empty()
        || component.ends_with(['.', ' '])
        || component.contains(['<', '>', ':', '"', '\\', '|', '?', '*'])
        || component.chars().any(char::is_control)
    {
        return false;
    }
    let folded = component.to_ascii_lowercase();
    if folded == ".lucifer" || folded.starts_with(".lucifer-partial-") {
        return false;
    }

    let stem = folded
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    if matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$") {
        return false;
    }
    let suffix = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"));
    !matches!(
        suffix,
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_expectation_and_default_route() {
        let hash = format!("blake3:{}", "ab".repeat(32));
        let args = ["push", "--hash", &hash, "--dry-run", "a", "lab:b"].map(Into::into);
        assert_eq!(
            parse(&args),
            Some(Options {
                dry_run: true,
                transport: Transport::Auto,
                expected: Some([0xab; 32])
            })
        );
        let duplicate = ["push", "--hash", &hash, "--hash", &hash, "a", "lab:b"].map(Into::into);
        assert_eq!(parse(&duplicate), None);
    }
}
