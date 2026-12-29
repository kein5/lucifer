use std::ffi::OsString;

const USAGE: &str = "usage: supply relative names or --files-from PATH [--null]";

pub(super) fn names(mut args: impl Iterator<Item = OsString>) -> Result<Vec<String>, &'static str> {
    let mut explicit = Vec::new();
    let mut path = None;
    let mut nul = false;
    while let Some(arg) = args.next() {
        let arg = arg
            .into_string()
            .map_err(|_| "invalid UTF-8 in batch arguments")?;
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
        } else if let Some(file) = arg.strip_prefix("--files-from=") {
            OsString::from(file)
        } else {
            explicit.push(arg);
            continue;
        };
        if file.is_empty() || path.replace(file).is_some() {
            return Err(USAGE);
        }
    }
    match path {
        Some(path) if explicit.is_empty() => {
            let text = std::fs::read_to_string(path).map_err(|_| "cannot read UTF-8 batch list")?;
            Ok(decode(&text, nul))
        }
        None if !nul => Ok(explicit),
        _ => Err(USAGE),
    }
}

fn decode(text: &str, nul: bool) -> Vec<String> {
    if nul {
        text.split_terminator('\0').map(str::to_owned).collect()
    } else {
        text.lines().map(str::to_owned).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_preserves_spaces_and_empty_entries_except_the_final_terminator() {
        for nul in [false, true] {
            assert!(decode("", nul).is_empty());
        }
        assert_eq!(decode(" a \r\n\n資料\n", false), [" a ", "", "資料"]);
        assert_eq!(decode("a\nb", false), ["a", "b"]);
        assert_eq!(decode("a\nb\0\0 c \0", true), ["a\nb", "", " c "]);
        assert_eq!(decode("a\0b", true), ["a", "b"]);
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
