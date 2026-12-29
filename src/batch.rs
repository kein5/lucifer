use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufRead, BufReader},
};

const USAGE: &str = "usage: supply relative names or --files-from PATH [--null]";

pub(super) fn names(mut args: impl Iterator<Item = OsString>) -> Result<Vec<String>, &'static str> {
    let mut explicit = Vec::new();
    let mut path = None;
    let mut nul = false;
    while let Some(arg) = args.next() {
        if arg == "--null" {
            if nul {
                return Err(USAGE);
            }
            nul = true;
            continue;
        }
        let file = if arg == "--files-from" {
            let file = args.next().ok_or(USAGE)?;
            if file.as_encoded_bytes().starts_with(b"--") {
                return Err(USAGE);
            }
            file
        } else if let Some(file) = list_path(&arg) {
            file
        } else {
            explicit.push(
                arg.into_string()
                    .map_err(|_| "invalid UTF-8 in batch arguments")?,
            );
            continue;
        };
        if file.is_empty() || path.replace(file).is_some() {
            return Err(USAGE);
        }
    }
    match path {
        Some(path) if explicit.is_empty() => File::open(path)
            .and_then(|file| decode(BufReader::new(file), nul))
            .map_err(|_| "cannot read UTF-8 batch list"),
        None if !nul => Ok(explicit),
        _ => Err(USAGE),
    }
}

fn list_path(arg: &std::ffi::OsStr) -> Option<OsString> {
    const PREFIX: &str = "--files-from=";
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = arg.as_bytes().strip_prefix(PREFIX.as_bytes())?;
        Some(std::ffi::OsStr::from_bytes(path).to_owned())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        arg.as_encoded_bytes().strip_prefix(PREFIX.as_bytes())?;
        let path: Vec<_> = arg.encode_wide().skip(PREFIX.len()).collect();
        Some(OsString::from_wide(&path))
    }
    #[cfg(not(any(unix, windows)))]
    arg.to_str()?.strip_prefix(PREFIX).map(OsString::from)
}

fn decode(reader: impl BufRead, nul: bool) -> io::Result<Vec<String>> {
    if nul {
        reader
            .split(0)
            .map(|entry| {
                String::from_utf8(entry?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            })
            .collect()
    } else {
        reader.lines().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn inline_list_path_preserves_unpaired_surrogates() {
        use std::os::windows::ffi::OsStringExt;
        let path = OsString::from_wide(&[0xd800]);
        let mut arg = OsString::from("--files-from=");
        arg.push(&path);
        assert_eq!(list_path(&arg), Some(path));
    }

    #[test]
    fn list_preserves_spaces_and_empty_entries_except_the_final_terminator() {
        let read =
            |text: &str, nul| decode(BufReader::with_capacity(1, text.as_bytes()), nul).unwrap();
        for nul in [false, true] {
            assert!(read("", nul).is_empty());
        }
        assert_eq!(read(" a \r\n\n資料\n", false), [" a ", "", "資料"]);
        assert_eq!(read("a\nb", false), ["a", "b"]);
        assert_eq!(read("a\rb\r", false), ["a\rb\r"]);
        assert_eq!(read("a\nb\0\0 c \0", true), ["a\nb", "", " c "]);
        assert_eq!(read("a\0資料", true), ["a", "資料"]);
    }

    #[test]
    fn invalid_utf8_after_a_valid_entry_rejects_the_whole_list() {
        for (bytes, nul) in [(b"a\n\xff", false), (b"a\0\xff", true)] {
            let reader = BufReader::with_capacity(1, bytes.as_slice());
            assert_eq!(
                decode(reader, nul).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn malformed_list_options_fail_before_reading_a_file() {
        for args in [
            &["--null"][..],
            &["--files-from"],
            &["--files-from="],
            &["--files-from", "--null"],
            &["--files-from", "f", "--null", "--null"],
            &["--files-from=f", "--files-from=g"],
            &["name", "--files-from=f"],
            &["--files-from", "f", "name"],
        ] {
            assert_eq!(names(args.iter().map(OsString::from)), Err(USAGE));
        }
    }
}
