use std::process::Command;

fn check(args: &[&str], code: i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_xfer"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}");
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    let prefix = match code {
        2 => "xfer: unpublished: usage:",
        8 => "xfer: unpublished: file transfer is unavailable",
        _ => panic!("missing diagnostic expectation for exit {code}"),
    };
    assert!(
        message.starts_with(prefix),
        "expected {prefix} for {args:?}"
    );
    assert!(!message.contains("secret"));
}

#[test]
fn recognized_directions_fail_closed_until_transfer_is_available() {
    check(&["push", "./secret", "lab:in/file"], 8);
}

#[test]
fn drive_paths_and_explicit_relative_paths_stay_local() {
    for local in [r"C:\secret", "C:/secret", "c:/secret", "./lab:secret"] {
        check(&["push", local, "lab:out"], 8);
        check(&["pull", "lab:out/file", local], 8);
        check(&["push", "source", local], 2);
        check(&["pull", local, "destination"], 2);
    }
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
        &["push", "--unknown", "lab:b"],
    ] {
        check(args, 2);
    }
}
