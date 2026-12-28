//! Shared transfer primitives for the sender and receiver.

pub mod account_format;
#[cfg(target_os = "linux")]
pub mod agent;
pub mod chunk;
#[cfg(any(target_os = "linux", windows))]
pub mod control;
#[cfg(target_os = "linux")]
pub mod initiator;
pub mod job_format;
pub mod layout;
#[cfg(target_os = "linux")]
mod linux;
pub mod manifest;
pub mod multifile;
pub mod plan;
#[cfg(any(target_os = "linux", windows, test))]
pub mod push_binding;
pub mod recovery;
pub mod sender;
#[cfg(any(target_os = "linux", windows))]
pub mod ssh;
#[cfg(windows)]
pub mod windows_account;
#[cfg(windows)]
pub mod windows_acl;
#[cfg(any(windows, test))]
pub mod windows_path;
#[cfg(windows)]
pub mod windows_pipe;
#[cfg(any(windows, test))]
pub mod windows_volume;

use recovery::checkpoint::publication::is_staging_name;

pub fn valid_name(name: &str) -> bool {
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

pub fn valid_alias(alias: &str) -> bool {
    alias.bytes().any(|b| b.is_ascii_alphanumeric())
        && !alias.starts_with('-')
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
