//! Lexical checks only. The Windows opener must still verify long names,
//! case, volume, reparse attributes, ownership and identity by handle.

pub(crate) fn single_component(part: &str) -> bool {
    if part.contains(['/', '\\'])
        || !crate::valid_name(part)
        || part.ends_with(['.', ' '])
        || part.contains(['<', '>', '"', '|'])
        || part.bytes().any(|byte| byte < 32)
        || part.encode_utf16().count() > 255
    {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    !stem.eq_ignore_ascii_case("CONIN$") && !stem.eq_ignore_ascii_case("CONOUT$")
}

/// Check an incoming wire name when this machine owns the Windows path.
pub fn wire(name: &str) -> bool {
    name.split('/').all(single_component)
}

/// Inspect raw spelling before Path components can erase dots or separators.
pub fn local(path: &std::ffi::OsStr) -> bool {
    let Some(path) = path.to_str() else {
        return false;
    };
    let relative = match path.as_bytes() {
        [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic() => &path[3..],
        [b'.', b'/' | b'\\', ..] => &path[2..],
        _ => path,
    };
    relative.split(['/', '\\']).all(single_component)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_open_cannot_skip_an_intermediate_directory() {
        for path in ["parent/child", r"parent\child"] {
            assert!(local(path.as_ref()));
            assert!(!single_component(path), "{path}");
        }
        assert!(single_component("写真.jpg"));
    }

    #[test]
    fn refuse_ambiguous_components_at_every_depth() {
        for bad in [
            "",
            ".",
            "..",
            "foo.",
            "foo ",
            "foo. ",
            "x:y",
            "x\0",
            "x\n",
            "x\u{1f}",
            "a*",
            "b?",
            "a<b",
            "a>b",
            "a|b",
            "x\"",
            "con .txt",
            "CoNin$.txt",
            "CONOUT$ ",
            "ConOut$",
            "Lpt².log",
            "COM¹",
            "aux",
            ".LuCiFeR",
            ".LUCIFER-partial-anything",
        ] {
            for name in [format!("dir/{bad}"), format!("dir/{bad}/file")] {
                assert!(!wire(&name), "{name:?}");
                assert!(!local(name.as_ref()), "{name:?}");
            }
        }
    }

    #[test]
    fn local_anchors_are_never_wire_names() {
        for name in [
            r"C:\dir\file",
            "z:/dir/file",
            "./file",
            r".\file",
            r"dir\file",
        ] {
            assert!(local(name.as_ref()), "{name}");
            assert!(!wire(name), "{name}");
        }
        for name in [
            "C:",
            "D:relative",
            "C:/",
            "C://file",
            r"\\server\share",
            r"\\?\C:\file",
            r"\\.\pipe\name",
            r"\rooted",
            "/rooted",
            "././file",
            "./C:/file",
            "dir//file",
            "dir/./file",
            r"dir\..\file",
            "dir/",
            "file:stream",
        ] {
            assert!(!local(name.as_ref()), "{name}");
            assert!(!wire(name), "{name}");
        }
    }

    #[test]
    fn count_utf16_units_per_component() {
        let limit = format!("{}x", "😀".repeat(127));
        for name in [format!("{limit}/{limit}"), ".config/写真 ..jpg".into()] {
            assert!(local(name.as_ref()));
            assert!(wire(&name));
        }
        let long = format!("{limit}x");
        assert!(!local(long.as_ref()));
        assert!(!wire(&long));
    }

    #[cfg(windows)]
    #[test]
    fn refuse_unpaired_surrogates() {
        use std::os::windows::ffi::OsStringExt;
        assert!(!local(&std::ffi::OsString::from_wide(&[0xd800])));
    }
}
