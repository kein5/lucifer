use std::{ffi::OsStr, fmt::Debug, process::Command};

fn check(args: &[impl AsRef<OsStr> + Debug], code: i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_xfer"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}");
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("unpublished"));
    assert!(!message.contains("secret"));
}

#[cfg(unix)]
#[test]
fn invalid_utf8_remote_names_are_rejected_without_echoing_arguments() {
    use std::os::unix::ffi::OsStrExt;

    let remote = OsStr::from_bytes(b"lab:secret-\xff");
    let local = OsStr::new("local-secret");
    check(&[OsStr::new("push"), local, remote], 2);
    check(&[OsStr::new("pull"), remote, local], 2);
}

#[cfg(unix)]
#[test]
fn non_utf8_local_paths_still_obey_operand_rules() {
    use std::os::unix::ffi::OsStrExt;

    let remote = OsStr::new("lab:remote-secret");
    for (local, code) in [
        (OsStr::from_bytes(b"secret-\xff"), 8),
        (OsStr::from_bytes(b"./lab:secret-\xff"), 8),
        (OsStr::from_bytes(b"lab:secret-\xff"), 2),
        (OsStr::from_bytes(b"-secret-\xff"), 2),
    ] {
        check(&[OsStr::new("push"), local, remote], code);
        check(&[OsStr::new("pull"), remote, local], code);
    }
}

#[test]
fn recognized_directions_fail_closed_until_transfer_is_available() {
    check(&["push", "./secret", "lab:in/file"], 8);
    check(&["pull", "lab:out/file", "C:\\secret"], 8);
    check(&["push", "./lab:secret", "lab:out"], 8);
}

#[test]
fn usage_errors() {
    for args in [
        &[][..],
        &["push"],
        &["pull", "lab:secret"],
        &["push", "a", "lab:b", "c"],
        &["cp", "a", "lab:b"],
        &["status", "lab", "secret"],
        &["verify", "a"],
        &["push", "lab:a", "b"],
        &["pull", "a", "lab:b"],
        &["push", "a", "b"],
        &["pull", "lab:a", "lab:b"],
        &["push", "a", "-lab:b"],
        &["push", "", "lab:b"],
        &["push", "a", "lab:"],
        &["pull", "C:/secret", "b"],
        &["push", "--unknown", "lab:b"],
    ] {
        check(args, 2);
    }
}
