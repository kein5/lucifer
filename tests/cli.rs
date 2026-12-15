use std::process::Command;

fn check(args: &[&str], code: i32) {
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

#[test]
fn options_apply_to_both_directions_without_claiming_success() {
    let hash = format!("blake3:{}", "0123456789abcdef".repeat(4));
    for route in ["auto", "ssh", "quic"] {
        check(
            &[
                "push",
                "--dry-run",
                "--transport",
                route,
                "--hash",
                &hash,
                "a",
                "lab:b",
            ],
            8,
        );
        check(
            &["pull", "--hash", &hash, "--transport", route, "lab:b", "a"],
            8,
        );
    }
}

#[test]
fn invalid_or_conflicting_options_are_usage_errors() {
    for flags in [
        &["--dry-run", "--dry-run"][..],
        &["--transport", "tcp"],
        &["--transport", "auto", "--transport", "ssh"],
        &["--hash"],
        &["--transport"],
    ] {
        check(&[&["push"], flags, &["secret", "lab:b"]].concat(), 2);
    }
    for hash in [
        "a".repeat(64),
        format!("blake3:{}", "a".repeat(63)),
        format!("blake3:{}", "A".repeat(64)),
        format!("blake3:{}", "0".repeat(65)),
        format!("blake3:{}", "g".repeat(64)),
    ] {
        check(&["pull", "--hash", &hash, "lab:secret", "b"], 2);
    }
}
