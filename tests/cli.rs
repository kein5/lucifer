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

#[test]
fn remote_names_must_be_portable_root_relative_files() {
    for remote in [
        ".:secret",
        "..:secret",
        "user@lab:file",
        "host name:file",
        "lab:/file",
        "lab:a//b",
        "lab:.",
        "lab:a/../b",
        "lab:a/./b",
        "lab:dir/",
        "lab:C:/file",
        "lab:a:b",
        "lab:a\\b",
        "lab:file.",
        "lab:dir /file",
        "lab:a\nb",
        "lab:NUL",
        "lab:aux.txt",
        "lab:cOn .txt",
        "lab:com1/file",
        "lab:LPT².bin",
        "lab:prn",
        "lab:CONOUT$",
        "lab:conin$.log",
        "lab:*.bin",
        "lab:file?",
        "lab:.LuCiFeR/private",
        "lab:a/.lucifer-partial-abc",
    ] {
        check(&["push", "secret", remote], 2);
        check(&["pull", remote, "secret"], 2);
    }
    for remote in [
        "lab:写真/冬 1.jpg",
        "lab:COM10",
        "lab:.config/a",
        "lab:nulled",
    ] {
        check(&["pull", remote, "secret"], 8);
    }
}

#[test]
fn remote_name_policy_applies_in_both_directions() {
    for remote in [
        "_-.:file",
        "１２:file",
        "é:file",
        "lab:dir/.LUCIFER",
        "lab:.LuCiFeR-PaRtIaL-",
        "lab:dir/.LUCIFER-partial-42/file",
        "lab:dir*/file",
        "lab:dir?/file",
    ] {
        check(&["push", "secret", remote], 2);
        check(&["pull", remote, "secret"], 2);
    }
    for remote in [
        "7:.lucifer.txt",
        "_.A-:dir/.lucifer-partial",
        "lab:dir/x.lucifer-partial-1",
    ] {
        check(&["push", "secret", remote], 8);
        check(&["pull", remote, "secret"], 8);
    }
}
