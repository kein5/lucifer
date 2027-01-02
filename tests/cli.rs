use std::{ffi::OsStr, fmt::Debug, process::Command};

fn xfer() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xfer"));
    command
        .env(
            "PATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
        )
        .env("XFER", env!("CARGO_BIN_EXE_xfer"));
    #[cfg(target_os = "linux")]
    HOME.with(|home| {
        command.env("HOME", &home.0);
    });
    command
}

fn check(args: &[impl AsRef<OsStr> + Debug], code: i32) {
    check_command(&mut xfer(), args, code);
}

fn check_command(command: &mut Command, args: &[impl AsRef<OsStr> + Debug], code: i32) {
    #[cfg(windows)]
    if code == 8 {
        use lucifer_xfer::{
            windows_account::Account,
            windows_volume::{IndexChain, ProfileError},
        };

        assert!(
            matches!(
                IndexChain::open(&Account::current().unwrap()),
                Err(ProfileError::MissingIndexDirectory)
            ),
            "run Windows copy argument tests in a clean profile without .xfer"
        );
    }
    let output = command.args(args).output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}");
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    let prefix = match code {
        2 => "xfer: usage:",
        4 => "xfer: SSH",
        8 => {
            if cfg!(any(target_os = "linux", windows)) {
                "xfer: no setup for "
            } else {
                "xfer: file transfer is unavailable"
            }
        }
        _ => panic!("missing diagnostic expectation for exit {code}"),
    };
    assert!(
        message.starts_with(prefix),
        "expected {prefix} for {args:?}"
    );
    assert!(!message.contains("secret"));
}

#[cfg(target_os = "linux")]
#[test]
fn batch_list_path_is_native_but_entries_must_be_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let dir = Home::new();
    let path = OsStr::from_bytes(b"names-\xff");
    let joined = OsStr::from_bytes(b"--files-from=names-\xff");
    let check = |args: &[&OsStr], reason: &str| {
        let output = xfer()
            .current_dir(&dir.0)
            .args(["push", "--batch", "local", "lab:remote"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!("xfer: {reason}\n")
        );
    };
    std::fs::write(dir.0.join(path), "a\na\n").unwrap();
    let duplicate = r#"duplicate relative name "a" at index 1"#;
    check(&[OsStr::new("--files-from"), path], duplicate);
    check(&[joined], duplicate);
    check(&[path], "invalid UTF-8 in batch arguments");
    std::fs::write(dir.0.join(path), b"\xff").unwrap();
    check(&[joined], "cannot read UTF-8 batch list");
}

#[test]
fn batch_lists_reject_empty_input_and_report_duplicates_in_both_formats() {
    let dir = std::env::temp_dir().join(format!("lucifer-list-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("names");
    for [command, source, destination] in [
        ["push", "local", "lab:remote"],
        ["pull", "lab:remote", "local"],
    ] {
        let check_list = |args: &[&str], reason: &str| {
            let output = xfer()
                .current_dir(&dir)
                .args([command, "--batch", source, destination])
                .args(args)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8(output.stderr).unwrap().trim_end(),
                format!("xfer: {reason}")
            );
        };
        check_list(&[], "empty batch list");
        std::fs::write(&path, "").unwrap();
        check_list(&["--files-from", "names"], "empty batch list");
        check_list(&["--files-from=names", "--null"], "empty batch list");
        let duplicate = r#"duplicate relative name "資料/a" at index 2"#;
        std::fs::write(&path, "資料/a\r\nb\r\n資料/a\r\n").unwrap();
        check_list(&["--files-from", "names"], duplicate);
        std::fs::write(&path, "資料/a\0b\0資料/a\0").unwrap();
        check_list(&["--null", "--files-from=names"], duplicate);
        check_list(&["--files-from", "names", "--null"], duplicate);
        check_list(
            &["--files-from", "names"],
            "invalid relative name at index 0",
        );
        std::fs::write(&path, b"a\na\n\xff").unwrap();
        check_list(&["--files-from", "names"], "cannot read UTF-8 batch list");
        std::fs::write(&path, b"a\0a\0\xff").unwrap();
        check_list(
            &["--files-from=names", "--null"],
            "cannot read UTF-8 batch list",
        );
        check_list(&["--files-from", "missing"], "cannot read UTF-8 batch list");

        #[cfg(any(target_os = "linux", windows))]
        {
            // Only "remote/" counts toward the prefix, not "lab:" or the local base.
            let room = lucifer_xfer::control::MAX_NAME - "remote/春".len();
            let exact = format!("{}春{}", "d/".repeat(room / 2), "x".repeat(room % 2));
            let reason = "remote name exceeds request limit at index 1";
            std::fs::write(&path, format!("{exact}\n{exact}x\n")).unwrap();
            check_list(&["--files-from", "names"], reason);
            std::fs::write(&path, format!("{exact}\0{exact}x\0")).unwrap();
            check_list(&["--null", "--files-from", "names"], reason);
        }
    }
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn batch_duplicate_reports_only_the_repeated_name_and_position() {
    for [command, source, destination] in [
        ["push", "local-secret", "lab:remote-secret"],
        ["pull", "lab:remote-secret", "local-secret"],
    ] {
        let output = xfer()
            .args([
                command,
                "--batch",
                source,
                destination,
                "資料/春.txt",
                "other-secret",
                "資料/春.txt",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap().trim_end(),
            r#"xfer: duplicate relative name "資料/春.txt" at index 2"#
        );
    }
}

#[test]
fn batch_diagnostic_does_not_treat_bases_or_list_files_as_entries() {
    check(
        &["push", "--batch", "secret", "lab:dir", "secret", "other"],
        2,
    );
    check(
        &[
            "pull",
            "--batch",
            "lab:dir",
            "local",
            "--files-from",
            "secret",
            "secret",
        ],
        2,
    );
}

#[cfg(unix)]
#[test]
fn invalid_utf8_command_is_rejected_without_echoing_arguments() {
    use std::os::unix::ffi::OsStrExt;

    let command = OsStr::from_bytes(b"push\xffsecret");
    check(&[command, OsStr::new("local"), OsStr::new("lab:file")], 2);
}

#[cfg(unix)]
#[test]
fn invalid_utf8_remote_names_are_rejected_without_echoing_arguments() {
    use std::os::unix::ffi::OsStrExt;

    let local = OsStr::new("local-secret");
    for remote in [
        OsStr::from_bytes(b"lab:secret-\xff"),
        OsStr::from_bytes(b"lab\xff:secret"),
    ] {
        check(&[OsStr::new("push"), local, remote], 2);
        check(&[OsStr::new("pull"), remote, local], 2);
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_local_paths_still_obey_operand_rules() {
    use std::os::unix::ffi::OsStrExt;

    let remote = OsStr::new("lab:remote-secret");
    let pull_non_utf8_leaf = if cfg!(target_os = "linux") { 2 } else { 8 };
    for (local, push, pull) in [
        (OsStr::from_bytes(b"secret-\xff"), 8, pull_non_utf8_leaf),
        (OsStr::from_bytes(b"dir-\xff/secret"), 8, 8),
        #[cfg(target_os = "linux")]
        (OsStr::from_bytes(b"secret-\xff/"), 2, 2),
        (
            OsStr::from_bytes(b"./lab:secret-\xff"),
            8,
            pull_non_utf8_leaf,
        ),
        (OsStr::from_bytes(b"C:/secret-\xff"), 8, pull_non_utf8_leaf),
        (OsStr::from_bytes(b"lab:secret-\xff"), 2, 2),
        (OsStr::from_bytes(b"lab\xff:secret"), 2, 2),
        (OsStr::from_bytes(b"-secret-\xff"), 2, 2),
    ] {
        check(&[OsStr::new("push"), local, remote], push);
        check(&[OsStr::new("pull"), remote, local], pull);
    }
}

#[test]
fn recognized_directions_fail_closed_until_transfer_is_available() {
    check(&["push", "./secret", "lab:in/file"], 8);
}

#[test]
fn unsupported_fast_mode_is_rejected_for_push_and_pull() {
    check(&["push", "--fast-unverified", "file", "lab:file"], 2);
    check(&["pull", "--fast-unverified", "lab:file", "file"], 2);
}

#[test]
fn fast_mode_rejects_abbreviations_duplicates_and_hashes() {
    let fast = "--fast-unverified";
    let hash = format!("blake3:{}", "a".repeat(64));
    for (command, from, to) in [("push", "file", "lab:file"), ("pull", "lab:file", "file")] {
        check(&[command, "--fast", from, to], 2);
        check(&[command, "--fast-unverifie", from, to], 2);
        check(&[command, fast, fast, from, to], 2);
        check(&[command, fast, "--hash", &hash, from, to], 2);
        check(&[command, "--hash", &hash, fast, from, to], 2);
    }
}

#[test]
fn local_names_starting_with_a_dash_require_an_explicit_path() {
    check(&["push", "-secret", "lab:file"], 2);
    check(&["pull", "lab:file", "-secret"], 2);
    check(&["push", "./-secret", "lab:file"], 8);
    check(&["pull", "lab:file", "./-secret"], 8);
}

#[test]
fn single_character_aliases_accept_relative_remote_files() {
    for remote in ["x:secret", "7:secret"] {
        check(&["push", "local", remote], 8);
        check(&["pull", remote, "local"], 8);
    }
}

#[test]
fn drive_paths_and_explicit_relative_paths_stay_local() {
    for local in [r"C:\secret", "C:/secret", "c:/secret"] {
        check(&["push", local, "lab:out"], 8);
        check(&["pull", "lab:out/file", local], 8);
        check(&["push", "source", local], 2);
        check(&["pull", local, "destination"], 2);
    }
}

#[test]
fn remote_alias_requires_ascii_and_at_least_one_letter_or_digit() {
    for remote in [
        ":secret",
        ".:secret",
        "..:secret",
        "_-.:secret",
        "lab写真:secret",
        "dir/lab:secret",
        r"dir\lab:secret",
    ] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
    check(&["push", "local", "lab-1.example:secret"], 8);
    check(&["pull", "_7:secret", "local"], 8);
}

#[test]
fn remote_aliases_reject_leading_dashes_but_file_names_allow_them() {
    check(&["push", "local", "-lab:secret"], 2);
    check(&["pull", "-lab:secret", "local"], 2);
    check(&["push", "local", "lab:-secret"], 8);
    check(&["pull", "lab:-secret", "local"], 8);
}

#[test]
fn trailing_arguments_are_not_silently_discarded() {
    let hash = format!("blake3:{}", "a".repeat(64));
    check(
        &[
            "push",
            "--dry-run",
            "--transport",
            "ssh",
            "--hash",
            &hash,
            "a",
            "lab:b",
            "secret",
        ],
        2,
    );
    for mut args in [vec!["push", "a", "lab:b"], vec!["pull", "lab:b", "a"]] {
        check(&[args[0], args[1], args[2], ""], 2);
        args.extend(["secret"; 128]);
        check(&args, 2);
    }
}

#[test]
fn remote_files_allow_spaces_and_at_signs_but_aliases_reject_them() {
    for remote in ["user@lab:secret", "lab host:secret", " lab:secret"] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
    check(&["push", "local", "lab:secret @ home"], 8);
    check(&["pull", "lab:secret @ home", "local"], 8);
}

#[test]
fn usage_errors() {
    for args in [
        &[][..],
        &["push"],
        &["push", "secret"],
        &["pull"],
        &["pull", "lab:secret"],
        &["pull", "lab:secret", ""],
        &["push", "a", "lab:b", "c"],
        &["pull", "lab:b", "a", "secret"],
        &["cp", "a", "lab:b"],
        &["secret", "a", "lab:b"],
        &["status", "lab", "secret"],
        &["verify", "a"],
        &["push", "C:secret", "lab:file"],
        &["pull", "lab:file", "C:secret"],
        &["push", "lab:a", "b"],
        &["pull", "a", "lab:b"],
        &["push", "a", "b"],
        &["push", "lab:a", "lab:b"],
        &["pull", "lab:a", "lab:b"],
        &["push", ".lab:secret", "lab:b"],
        &["pull", "lab:b", ".lab:secret"],
        &["push", "", "lab:b"],
        &["push", "a", "lab:"],
        &["push", "--unknown", "lab:b"],
    ] {
        check(args, 2);
    }
}

#[test]
fn remote_paths_reject_absolute_windows_drive_paths() {
    for remote in ["lab:C:/secret", r"lab:C:\secret"] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
}

#[test]
fn remote_paths_require_nonempty_components_without_dot_traversal() {
    for remote in [
        "lab:/secret",
        "lab:dir//secret",
        "lab:secret/",
        "lab:secret/.",
        "lab:secret/..",
        r"lab:secret\.",
        r"lab:secret\..",
        "lab:.",
        "lab:..",
        "lab:./secret",
        "lab:../secret",
        r"lab:.\secret",
        r"lab:..\secret",
        "lab:dir/./secret",
        "lab:dir/../secret",
        r"lab:\secret",
        r"lab:dir\\secret",
        r"lab:secret\",
        r"lab:dir\.\secret",
        r"lab:dir\..\secret",
        r"lab:dir\../secret",
        r"lab:dir/..\secret",
        r"lab:dir/\secret",
        r"lab:dir\/secret",
    ] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
    for remote in [
        "lab:.config/写真..jpg",
        "lab:dir/..secret",
        r"lab:.config\写真..jpg",
        r"lab:dir/sub\secret",
        r"lab:dir\sub/secret",
    ] {
        check(&["push", "local", remote], 8);
        check(&["pull", remote, "local"], 8);
    }
}

#[test]
fn numeric_prefixes_are_not_local_drives() {
    for local in ["7:/secret", r"7:\secret"] {
        check(&["push", local, "lab:file"], 2);
        check(&["pull", "lab:file", local], 2);
    }
}

#[test]
fn remote_names_reject_alternate_stream_syntax() {
    for remote in [
        "lab:secret:",
        "lab:secret:stream",
        "lab:dir/secret::$DATA",
        "lab:dir:stream/secret",
        r"lab:dir:stream\secret",
    ] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
}

#[test]
fn remote_names_reject_wildcards() {
    for remote in ["lab:dir*/secret", "lab:dir/sec?ret"] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
}

#[test]
fn remote_paths_reject_reserved_device_components() {
    for remote in [
        "lab:CON",
        "lab:dir/nul.secret.txt",
        r"lab:PrN\secret",
        "lab:aux .txt",
        "lab:com1/secret",
        "lab:LPT9",
        "lab:Com¹.txt",
        "lab:lpt³/secret",
        "lab:a月/CON",
    ] {
        check(&["push", "local", remote], 2);
        check(&["pull", remote, "local"], 2);
    }
    for remote in [
        "lab:console",
        "lab:a月",
        "lab:.nul",
        "lab:com10",
        "lab:lpt0",
        "CON:file",
    ] {
        check(&["push", "local", remote], 8);
        check(&["pull", remote, "local"], 8);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_local_operands_fail_before_index_creation() {
    let home = Home::new();
    let reject = |args: &[&str]| check_command(xfer().env("HOME", &home.0), args, 2);
    for local in [
        ".",
        "..",
        "dir/",
        "dir/.",
        "dir/..",
        "dir/../secret",
        "dir//secret",
        "//secret",
        "dir/.LuCiFeR/secret",
        ".lucifer-partial-secret",
    ] {
        reject(&["push", local, "missing:secret"]);
        reject(&["pull", "missing:secret", local]);
    }
    assert!(!home.0.join(".xfer").exists());
    check(&["pull", "lab:file", "/dir/.lucifer.txt"], 8);
    check(&["push", "dir/./file", "missing:secret"], 4);
}

#[cfg(target_os = "linux")]
#[test]
fn ssh_failures_are_distinct_from_an_unsupported_transfer() {
    check(&["push", "local", "missing:secret"], 4);
    check(&["pull", "noisy:secret", "local"], 4);
    check(&["pull", "lab:secret $(echo file)", "local"], 8);
}

#[cfg(target_os = "linux")]
#[test]
fn remote_name_must_fit_the_request_frame() {
    let mut remote = format!("lab:{}", "a".repeat(65536 - 41));
    check(&["push", "local", &remote], 8);
    remote.push('a');
    check(&["push", "local", &remote], 2);
}

#[cfg(target_os = "linux")]
#[test]
fn incompatible_agent_is_distinct_from_an_unsupported_transfer() {
    let output = xfer()
        .args(["pull", "incompatible:secret", "local"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(8));
    assert_eq!(output.stderr, b"xfer: unsupported SSH agent protocol\n");
    assert!(output.stdout.is_empty());
}

#[test]
fn remote_paths_exclude_staging_components_but_allow_similar_names() {
    for (remote, code) in [
        ("lab:.lucifer", 2),
        ("lab:dir/.LuCiFeR/secret", 2),
        (r"lab:dir\.LUCIFER-PARTIAL-secret", 2),
        ("lab:.lucifer-partial-/file", 2),
        ("lab:.lucifer.txt/.lucifer-partial", 8),
    ] {
        check(&["push", "local", remote], code);
        check(&["pull", remote, "local"], code);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn closed_stderr_does_not_change_ssh_exit_codes() {
    for (args, expected) in [
        (&["agent", "--stdio"][..], 4),
        (&["push", "local", "missing:file"], 4),
        (&["pull", "lab:file", "local"], 8),
        (&["push", "local", "incompatible:file"], 8),
        (&["push"], 2),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = xfer().args(args).stderr(writer).output().unwrap();
        assert_eq!(output.status.code(), Some(expected), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn retries_send_the_saved_job_with_a_fresh_nonce() {
    use lucifer_xfer::{
        initiator::{PendingJob, open_index_directory},
        recovery::reconcile::Direction,
    };
    use std::path::Path;

    let home = HOME.with(|home| home.0.clone());
    let directory = open_index_directory(&home).unwrap();
    for (direction, args) in [
        (Direction::Push, ["push", "local", "capture:file"]),
        (Direction::Pull, ["pull", "capture:file", "local"]),
    ] {
        let pending =
            PendingJob::open_copy(&directory, direction, Path::new("local"), "capture", "file")
                .unwrap();
        let id = pending.job();
        let blocked = xfer().args(args).output().unwrap();
        assert_eq!(blocked.status.code(), Some(6));
        assert!(blocked.stdout.is_empty());
        assert!(blocked.stderr.starts_with(b"xfer: unknown:"));
        assert!(!home.join("request").exists());
        drop(pending);
        let send = || {
            let output = xfer().args(args).output().unwrap();
            assert_eq!(output.status.code(), Some(8));
            let bytes = std::fs::read(home.join("request")).unwrap();
            std::fs::remove_file(home.join("request")).unwrap();
            let request = &bytes[b"\0\0\0\x06XFER\x01\x01".len() + 4..];
            assert_eq!(request[..16], id.to_be_bytes());
            request[16..32].to_vec()
        };
        assert_ne!(send(), send());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn missing_home_stops_before_ssh() {
    let output = xfer()
        .env_remove("HOME")
        .args(["push", "local", "lab:file"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(9));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.starts_with(b"xfer: unknown:"));
}

#[cfg(target_os = "linux")]
thread_local! {
    static HOME: Home = Home::new();
}

#[cfg(target_os = "linux")]
struct Home(std::path::PathBuf);

#[cfg(target_os = "linux")]
impl Home {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "xfer-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

#[cfg(target_os = "linux")]
impl Drop for Home {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn configured_cli_negotiates_file_transfer_and_rejects_invalid_settings() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let home = Home::new();
    lucifer_xfer::initiator::open_index_directory(&home.0).unwrap();
    let key = blake3::hash(b"configured");
    let pair = home.0.join(format!(".xfer/principals-{key}"));
    fs::write(&pair, [[1; 16], [2; 16]].concat()).unwrap();
    fs::set_permissions(&pair, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.0.join("source"), b"file").unwrap();
    let push = ["push", "source", "configured:file"];
    let pull = ["pull", "configured:file", "destination"];
    let run = |args: [&str; 3]| {
        xfer()
            .current_dir(&home.0)
            .env("HOME", &home.0)
            .args(args)
            .output()
            .unwrap()
    };
    let hello = home.0.join("hello");
    let wrong = format!("blake3:{}", "0".repeat(64));
    let rejected = xfer()
        .current_dir(&home.0)
        .env("HOME", &home.0)
        .args(["push", "--hash", &wrong, "source", "configured:file"])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(5));
    assert!(!hello.exists());
    let hash = format!("blake3:{}", blake3::hash(b"file"));
    for (flags, greeting) in [
        (&["--dry-run"][..], b"\0\0\0\x06XFER\x01\x41"),
        (&["--hash", hash.as_str()][..], b"\0\0\0\x06XFER\x02\x35"),
        (&[][..], b"\0\0\0\x06XFER\x02\x15"),
    ] {
        let failed = xfer()
            .current_dir(&home.0)
            .env("HOME", &home.0)
            .env("OLD_AGENT", "1")
            .arg("push")
            .args(flags)
            .args(["source", "configured:file"])
            .output()
            .unwrap();
        assert_eq!(failed.status.code(), Some(8));
        assert_eq!(fs::read(&hello).unwrap(), greeting);
        fs::remove_file(&hello).unwrap();
    }
    let failed = run(push);
    assert_eq!(failed.status.code(), Some(4));
    assert!(failed.stdout.is_empty());
    assert!(failed.stderr.starts_with(b"xfer: job "));
    assert!(failed.stderr.ends_with(b"xfer: push preparation failed\n"));
    assert_eq!(fs::read(&hello).unwrap(), b"\0\0\0\x06XFER\x02\x15");
    fs::remove_file(&hello).unwrap();
    let missing = run(["pull", "configured:file", "missing/destination"]);
    assert_eq!(missing.status.code(), Some(9));
    assert!(!hello.exists());
    let unconfigured = run(["pull", "lab:file", "source"]);
    assert_eq!(unconfigured.status.code(), Some(8));
    assert_eq!(
        unconfigured.stderr,
        b"xfer: no setup for lab; run xfer setup --import lab first\n"
    );
    let failed = run(pull);
    assert!(
        failed
            .stderr
            .ends_with(b"xfer: SSH agent exchange failed\n")
    );
    assert_eq!(failed.status.code(), Some(4));
    assert!(failed.stdout.is_empty());
    assert_eq!(fs::read(&hello).unwrap(), b"\0\0\0\x06XFER\x01\x13");
    assert!(!home.0.join("destination").exists());
    fs::remove_file(&hello).unwrap();
    fs::write(pair, b"invalid").unwrap();
    let invalid = run(push);
    assert_eq!(invalid.status.code(), Some(9));
    assert!(invalid.stdout.is_empty());
    assert_eq!(
        invalid.stderr,
        b"xfer: cannot read push principals; check the imported setup\n"
    );
    assert!(!hello.exists());
    let invalid = run(pull);
    assert!(invalid.stdout.is_empty());
    assert_eq!(invalid.status.code(), Some(9));
    assert_eq!(
        invalid.stderr,
        b"xfer: cannot read pull principals; check the imported setup\n"
    );
    assert!(!hello.exists());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn import_requires_a_host_alias_and_shows_the_syntax() {
    for alias in ["-bad", "a:b"] {
        check(&["setup", "--import", alias], 2);
    }
    let output = xfer().args(["setup", "--import"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("--import HOST")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn import_requires_explicit_consent_and_never_displays_ids() {
    use std::{fs, io::Write, process::Stdio};
    for args in [["setup", "--access", ""], ["setup", "--access", "all"]] {
        check(&args, 2);
    }
    let home = Home::new();
    let run = |answer: &[u8], code: i32| {
        let mut child = xfer()
            .args(["setup", "--import", "setup-fixture"])
            .env("HOME", &home.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(answer).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stdout.is_empty());
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!err.contains("abcdefghijklmnop") && !err.contains("ABCDEFGHIJKLMNOP"));
        assert_eq!(
            fs::read(home.0.join("hello")).unwrap(),
            b"\0\0\0\x06XFER\x01\x09"
        );
    };
    for answer in ["", "\n", "y\n", "yes!\n", "yes"] {
        run(answer.as_bytes(), 9);
        assert!(!home.0.join(".xfer").exists());
    }
    run(b"yes\n", 0);
    run(b"", 0);
    let key = blake3::hash(b"setup-fixture");
    assert_eq!(
        fs::read(home.0.join(format!(".xfer/principals-{key}"))).unwrap(),
        b"abcdefghijklmnopABCDEFGHIJKLMNOP"
    );
}

#[test]
fn explicit_relative_prefix_does_not_allow_windows_streams() {
    let status = if cfg!(windows) { 2 } else { 8 };
    check(&["push", "source", "./lab:secret"], 2);
    check(&["pull", "./lab:secret", "destination"], 2);
    check(&["push", "./lab:secret", "lab:out"], status);
    check(&["pull", "lab:out", "./lab:secret"], status);
}

#[cfg(windows)]
fn without_setup(alias: &str) -> (i32, String) {
    use lucifer_xfer::{
        windows_account::Account,
        windows_volume::{IndexChain, ProfileError},
    };

    match IndexChain::open(&Account::current().unwrap()) {
        Ok(_) | Err(ProfileError::MissingIndexDirectory) => {
            (8, format!("xfer: no setup for {alias}\n"))
        }
        Err(_) => (9, "xfer: cannot open the pending copy index\n".into()),
    }
}

#[cfg(windows)]
fn expect(args: &[&str], code: i32, message: &str) {
    let output = xfer().args(args).output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(String::from_utf8(output.stderr).unwrap(), message);
}

#[cfg(windows)]
#[test]
fn windows_dry_run_without_setup_stops_before_ssh() {
    let alias = format!("xfer-cli-dry-run-{}", std::process::id());
    let remote = format!("{alias}:dir/file");
    let (code, message) = without_setup(&alias);
    expect(
        &["push", "--dry-run", "missing-source", &remote],
        code,
        &message,
    );
    expect(
        &["pull", "--dry-run", &remote, "destination"],
        code,
        &message,
    );
    check(&["push", "missing-source", &remote], 8);
    check(&["pull", &remote, "destination"], 8);
}

#[cfg(windows)]
#[test]
fn windows_dry_run_rejects_hash_and_invalid_forms_before_setup() {
    use lucifer_xfer::control::{
        MAX_HASH_NAME, MAX_NAME,
        inspect::{MAX_PULL_NAME, MAX_PUSH_NAME},
    };

    let alias = format!("xfer-cli-dry-run-{}", std::process::id());
    let remote = format!("{alias}:file");
    let hash = format!("blake3:{}", "0".repeat(64));
    for (command, from, to) in [("push", "file", &*remote), ("pull", &*remote, "file")] {
        check(&[command, "--hash", &hash, from, to], 8);
        check(&[command, "--dry-run", "--hash", &hash, from, to], 2);
        check(&[command, "--hash", &hash, "--dry-run", from, to], 2);
        check(&[command, "--dry-run", "--dry-run", from, to], 2);
        check(&[command, "--dry-run", from, to, "extra"], 2);
        check(&[command, "--dry-run", from], 2);
        check(&[command, from, "--dry-run", to], 2);
    }
    check(&["push", "--dry-run", "-file", &remote], 2);
    check(&["pull", "--dry-run", &remote, "C:file"], 2);
    let (code, message) = without_setup(&alias);
    let remote_at_limit = |bytes: usize| {
        format!(
            "{alias}:{}{}",
            "界".repeat(bytes / 3),
            "a".repeat(bytes % 3)
        )
    };
    let mut source = remote_at_limit(MAX_NAME);
    check(&["pull", &source, "file"], 8);
    source.push('a');
    expect(
        &["pull", &source, "file"],
        2,
        "xfer: pull source name is too long\n",
    );
    for (flags, limit) in [(&[][..], MAX_NAME), (&["--hash", &hash], MAX_HASH_NAME)] {
        let mut destination = remote_at_limit(limit);
        check(&[&["push"][..], flags, &["file", &destination]].concat(), 8);
        destination.push('a');
        expect(
            &[&["push"][..], flags, &["file", &destination]].concat(),
            2,
            "xfer: push destination name is too long\n",
        );
    }
    let push = remote_at_limit(MAX_PUSH_NAME);
    let pull = remote_at_limit(MAX_PULL_NAME);
    expect(&["push", "--dry-run", "file", &push], code, &message);
    expect(&["pull", "--dry-run", &pull, "file"], code, &message);
    check(&["push", "--dry-run", "file", &format!("{push}a")], 2);
    check(&["pull", "--dry-run", &format!("{pull}a"), "file"], 2);
    let usage = xfer().arg("push").output().unwrap();
    let usage = String::from_utf8(usage.stderr).unwrap();
    assert!(usage.contains("xfer push [--hash blake3:HEX | --dry-run] LOCAL HOST:FILE"));
    assert!(usage.contains("xfer pull [--hash blake3:HEX | --dry-run] HOST:FILE LOCAL"));
}

#[cfg(windows)]
#[test]
fn reject_unsafe_local_paths_before_attempting_a_copy() {
    for path in [
        "secret.",
        "dir /file",
        r"C:\nul.txt",
        r"\\host\share",
        "dir/../file",
    ] {
        check(&["push", path, "lab:out"], 2);
        check(&["pull", "lab:out", path], 2);
    }
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn pull_rejects_invalid_hash_values() {
    for value in [
        format!("blake3:{}", "a".repeat(63)),
        format!("blake3:{}", "a".repeat(65)),
        format!("blake3:{}", "A".repeat(64)),
        format!("blake3:{}", "g".repeat(64)),
        format!("sha256:{}", "a".repeat(64)),
    ] {
        check(&["pull", "--hash", &value, "lab:file", "out"], 2);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn hash_requires_a_lowercase_blake3_digest_before_the_operands() {
    let hash = format!("blake3:{}", "a".repeat(64));
    check(&["pull", "--hash", &hash, "lab:file", "out"], 8);
    check(&["push", "--hash", &hash, "file", "lab:out", "extra"], 2);
    check(
        &[
            "push",
            "--hash",
            &hash,
            "file",
            &format!("lab:{}", "a".repeat(lucifer_xfer::control::MAX_NAME - 31)),
        ],
        2,
    );
}

#[cfg(target_os = "linux")]
#[test]
fn dry_run_rejects_combined_flags_and_oversized_requests_before_setup() {
    use lucifer_xfer::control::inspect::{MAX_PULL_NAME, MAX_PUSH_NAME};

    let hash = format!("blake3:{}", "0".repeat(64));
    for (command, from, to) in [("push", "file", "lab:file"), ("pull", "lab:file", "file")] {
        check(&[command, "--dry-run", "--hash", &hash, from, to], 2);
        check(&[command, "--hash", &hash, "--dry-run", from, to], 2);
        check(&[command, "--dry-run", "--dry-run", from, to], 2);
    }
    let mut push = format!("lab:{}", "a".repeat(MAX_PUSH_NAME));
    let mut pull = format!("lab:{}", "a".repeat(MAX_PULL_NAME));
    check(&["push", "--dry-run", "file", &push], 8);
    check(&["pull", "--dry-run", &pull, "file"], 8);
    push.push('a');
    pull.push('a');
    check(&["push", "--dry-run", "file", &push], 2);
    check(&["pull", "--dry-run", &pull, "file"], 2);
}

#[cfg(windows)]
#[test]
fn windows_owner_setup_without_confirmation_cannot_grant_new_access() {
    check(&["setup", "--check", "extra"], 2);
    check(&["setup", "--access", "all"], 2);

    let inspect = || xfer().args(["setup", "--check"]).output().unwrap();
    let before = inspect();
    assert!(before.stdout.is_empty());
    let report = String::from_utf8(before.stderr).unwrap();
    match before.status.code() {
        Some(0) => assert!(report.contains("Setup verified.")),
        Some(9) => assert!(report.contains("xfer: setup:")),
        code => panic!("unexpected setup result {code:?}: {report}"),
    }
    assert!(!report.contains("Type yes"));

    for mode in ["read", "create", "read-create"] {
        let output = xfer().args(["setup", "--access", mode]).output().unwrap();
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        let existing = format!("Access: {mode}");
        if before.status.success() && report.lines().any(|line| line == existing) {
            assert!(output.status.success(), "{message}");
        } else {
            assert_eq!(output.status.code(), Some(9), "{message}");
            assert!(message.contains("xfer: setup:"));
            if report.contains("no configuration, run xfer setup --access") {
                assert!(message.contains(&format!("Grant {mode} under root")));
                assert!(message.contains("cancelled"));
            }
        }
    }
    let after = inspect();
    assert_eq!(after.status, before.status);
    assert_eq!(after.stderr, report.as_bytes());
}
