#![cfg(windows)]

use lucifer_xfer::{
    control::inspect::{Refusal, request},
    layout::Layout,
    recovery::reconcile::Direction::{Pull, Push},
    windows_account::Account,
    windows_volume::{IndexChain, ProfileChain},
};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    process::{Command, Stdio},
};

const XFER: &str = env!("CARGO_BIN_EXE_xfer");

#[test]
#[ignore = "creates setup in the disposable Windows runner profile"]
fn configured_agent_inspects_without_transfer_records() -> io::Result<()> {
    assert_eq!(
        std::env::var("XFER_TEST_RUNNER").as_deref(),
        Ok("github-hosted")
    );
    let account = Account::current()?;
    let index = account.profile().join(".xfer");
    let agent = account.profile().join(".xfer-agent");
    let root = agent.join("root");
    for path in [&index, &agent] {
        assert_eq!(
            path.symlink_metadata().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    let mut setup = Command::new(XFER)
        .args(["setup", "--access", "read-create"])
        .stdin(Stdio::piped())
        .spawn()?;
    setup.stdin.take().unwrap().write_all(b"yes\r\n")?;
    assert!(setup.wait()?.success());
    assert!(
        Command::new(XFER)
            .args(["setup", "--check"])
            .status()?
            .success()
    );
    let ids = ProfileChain::open(&account).unwrap().inspect(&account)?.ids;
    IndexChain::import(&account, "lab", &ids, || Ok(())).unwrap();
    fs::write(index.join("local"), b"local")?;
    fs::write(root.join("source"), b"remote")?;

    let snapshot = || -> io::Result<_> {
        let mut files = BTreeMap::new();
        for dir in [&index, &agent, &root] {
            for entry in fs::read_dir(dir)? {
                let path = entry?.path();
                let bytes = if path == root {
                    None
                } else {
                    Some(fs::read(&path)?)
                };
                files.insert(path, bytes);
            }
        }
        Ok(files)
    };
    let before = snapshot()?;
    for args in [
        ["pull", "unregistered:source", "new"],
        ["push", "local", "unregistered:new"],
    ] {
        let rejected = Command::new(XFER).current_dir(&index).args(args).output()?;
        assert_eq!(rejected.status.code(), Some(8), "{rejected:?}");
        assert!(rejected.stdout.is_empty());
        assert_eq!(
            rejected.stderr,
            b"xfer: no setup for unregistered; run xfer setup --import unregistered first\n"
        );
        assert_eq!(snapshot()?, before);
    }

    for (direction, local, name, expected) in [
        (Push, "local", "new", Ok(Layout::new(5).unwrap())),
        (Pull, "new", "source", Ok(Layout::new(6).unwrap())),
        (Push, "local", "source", Err(Refusal::Collision)),
        (Pull, "new", "missing", Err(Refusal::Missing)),
    ] {
        let (pair, remote) = IndexChain::open(&account)
            .unwrap()
            .prepare_inspect(&account, "lab", direction, &index.join(local))
            .unwrap();
        let mut child = Command::new(XFER)
            .args(["agent", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let reply = request(
            child.stdout.as_mut().unwrap(),
            &mut child.stdin.take().unwrap(),
            &pair,
            remote,
            name,
        );
        let output = child.wait_with_output()?;
        assert!(
            output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
        assert_eq!(reply?, expected);
        assert_eq!(snapshot()?, before);
    }

    for (args, code, diagnostic) in [
        (
            ["push", "--dry-run", "missing", "lab:new"],
            9,
            "cannot read push source",
        ),
        (
            ["pull", "--dry-run", "lab:source", "local"],
            6,
            "pull destination conflict",
        ),
    ] {
        let output = Command::new(XFER).current_dir(&index).args(args).output()?;
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(diagnostic),
            "{output:?}"
        );
        assert_eq!(snapshot()?, before);
    }
    check_unconfirmed_pull()?;
    assert_eq!(snapshot()?, before);
    Ok(())
}

fn check_unconfirmed_pull() -> io::Result<()> {
    use lucifer_xfer::{
        chunk,
        control::{initiate_pull, progress::Transfer},
        manifest::{Manifest, wire},
        recovery::checkpoint::{batch::Attempt, confirmation},
        ssh::{Stage, records::Clock},
    };

    let mut child = Command::new(XFER)
        .args(["agent", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let attempt = Attempt { job: 1, nonce: 2 };
    let clock = Clock::new(Stage::Greeting, Stage::Greeting.deadline());
    let (mut input, mut output) = clock.open(
        child.stdout.as_mut().unwrap(),
        child.stdin.take().unwrap(),
        Some((Transfer::Pull, attempt)),
    )?;
    initiate_pull(&mut input, &mut output, attempt, "source")?;
    let bytes = wire::read(&mut input, attempt, 2, None).unwrap();
    let manifest = Manifest::parse(&bytes, None).unwrap();
    assert_eq!(manifest.file_digest(), blake3::hash(b"remote").as_bytes());
    chunk::finish(&mut output, attempt, 0)?;
    confirmation::read(&mut input, attempt, 3, manifest.id())?;
    drop(output);
    let result = child.wait_with_output()?;
    assert_eq!(result.status.code(), Some(4), "{result:?}");
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("unknown: pull completion unconfirmed"),
        "{result:?}"
    );
    Ok(())
}

#[test]
#[ignore = "queries the job published by pull_retry_reports_the_published_job"]
fn binary_pull_checks_the_saved_hash_before_reporting_completion() -> io::Result<()> {
    use lucifer_xfer::job_format::{Retry, WindowsPullDestination};

    assert_eq!(
        std::env::var("XFER_TEST_RUNNER").as_deref(),
        Ok("github-hosted")
    );
    let account = Account::current()?;
    let file = account.profile().join(".xfer").join("received");
    assert_eq!(fs::read(&file)?, b"remote");
    let digest = blake3::hash(b"remote");
    let destination = WindowsPullDestination::resolve(file.as_os_str(), "".as_ref())?;
    let id = {
        let chain = IndexChain::open(&account).unwrap();
        let (job, retry) = chain
            .open_pull(
                &account,
                &destination,
                "lab",
                "source",
                Some(*digest.as_bytes()),
            )
            .unwrap();
        assert_eq!(retry, Retry::Query);
        job.job()
    };
    let pull = |flags: &[&str]| {
        Command::new(XFER)
            .arg("pull")
            .args(flags)
            .arg("lab:source")
            .arg(&file)
            .output()
    };
    let conflict = pull(&[])?;
    assert_eq!(conflict.status.code(), Some(6), "{conflict:?}");
    assert!(conflict.stdout.is_empty());
    assert_eq!(
        conflict.stderr,
        b"xfer: unknown: --hash conflicts with saved plan\n"
    );
    let hash = format!("blake3:{digest}");
    let pair = file.with_file_name(format!("principals-{}", blake3::hash(b"lab")));
    let saved = file.with_file_name("saved-pair");
    fs::rename(&pair, &saved)?;
    let unknown = pull(&["--hash", &hash]);
    fs::rename(&saved, &pair)?;
    let unknown = unknown?;
    assert_eq!(unknown.status.code(), Some(4), "{unknown:?}");
    assert!(unknown.stdout.is_empty());
    assert_eq!(
        unknown.stderr,
        b"xfer: unknown: pull completion unconfirmed\n"
    );

    let completed = pull(&["--hash", &hash])?;
    assert!(completed.status.success(), "{completed:?}");
    assert!(completed.stdout.is_empty());
    assert_eq!(
        completed.stderr,
        format!("xfer: completed: job {id:032x} blake3:{digest}\n").as_bytes()
    );
    assert_eq!(fs::read(file)?, b"remote");
    Ok(())
}

#[test]
#[ignore = "pushes to the agent configured by configured_agent_inspects_without_transfer_records"]
fn binary_agent_publishes_a_push_and_refuses_a_taken_name() -> io::Result<()> {
    use lucifer_xfer::{
        job_format::{Retry, WindowsPushSource},
        manifest::Digest,
        push_binding::Principals,
        ssh::{PushStatus, Stage},
        windows_pipe::Child,
        windows_volume::TransferPushError,
    };

    assert_eq!(
        std::env::var("XFER_TEST_RUNNER").as_deref(),
        Ok("github-hosted")
    );
    let account = Account::current()?;
    let local = account.profile().join(".xfer").join("local");
    let data = fs::read(&local)?;
    let digest = *blake3::hash(&data).as_bytes();
    let root = account.profile().join(".xfer-agent").join("root");
    let chain = IndexChain::open(&account).unwrap();
    let ids = chain.push_principals(&account, "lab")?.unwrap();
    let principals = Principals {
        initiator: &ids.initiator,
        agent: &ids.agent,
    };
    let source = WindowsPushSource::resolve(local.as_os_str(), "".as_ref())?;
    let open = |remote: &'static str, expected: Option<Digest>| {
        chain
            .open_push(&account, &source, "lab", remote, expected, principals)
            .unwrap()
    };
    let agent = || -> io::Result<_> {
        let child = Child::spawn(&account, XFER.as_ref(), &["agent", "--stdio"])?;
        Ok((child, Stage::Greeting.deadline()))
    };
    let push = |remote: &'static str, expected: Option<Digest>| -> io::Result<_> {
        let (job, retry) = open(remote, expected);
        assert_eq!(retry, Retry::Transfer, "{remote}");
        let prepared = job
            .prepare_push(&source, "lab", principals, remote, expected)
            .unwrap();
        let (child, greeting) = agent()?;
        let result = prepared.transfer_over_child(child, greeting);
        Ok(result.map(|(_job, status)| status))
    };

    for (remote, expected) in [("arrived", None), ("arrived-hashed", Some(digest))] {
        let status = push(remote, expected)?.unwrap();
        assert!(
            matches!(status, PushStatus::Complete(Ok(()))),
            "{remote}: {status:?}"
        );
        assert_eq!(fs::read(root.join(remote))?, data, "{remote}");

        let (job, retry) = open(remote, expected);
        assert_eq!(retry, Retry::Query, "{remote}");
        let started = job.started_push(&source, "lab", principals, remote, expected)?;
        let (child, greeting) = agent()?;
        let status =
            started.resume_over_child(child, greeting, || panic!("staged after a receipt"))?;
        assert!(
            matches!(status, PushStatus::Complete(Ok(()))),
            "{remote}: {status:?}"
        );
    }

    let taken = root.join("source");
    assert_eq!(fs::read(&taken)?, b"remote");
    // The repeat checks that the first refusal left the job unstarted.
    for _ in 0..2 {
        let result = push("source", None)?;
        assert!(
            matches!(&result, Err(TransferPushError::Refused(error))
                if error.kind() == io::ErrorKind::AlreadyExists),
            "{result:?}"
        );
        assert_eq!(fs::read(&taken)?, b"remote");
    }
    Ok(())
}

#[test]
#[ignore = "transfers through the agent configured by configured_agent_inspects_without_transfer_records"]
fn binary_agent_receives_two_chunks_and_serves_them_back() -> io::Result<()> {
    use lucifer_xfer::{
        job_format::{Retry, WindowsPullDestination, WindowsPushSource},
        layout::CHUNK_SIZE,
        push_binding::Principals,
        ssh::{PushStatus, Stage},
        windows_pipe::Child,
    };

    assert_eq!(
        std::env::var("XFER_TEST_RUNNER").as_deref(),
        Ok("github-hosted")
    );
    let account = Account::current()?;
    let index = account.profile().join(".xfer");
    let data: Vec<u8> = (0..CHUNK_SIZE as usize + 1)
        .map(|i| (i % 257) as u8)
        .collect();
    let digest = blake3::hash(&data);
    let local = index.join("two-chunks");
    fs::write(&local, &data)?;
    let chain = IndexChain::open(&account).unwrap();
    let ids = chain.push_principals(&account, "lab")?.unwrap();
    let principals = Principals {
        initiator: &ids.initiator,
        agent: &ids.agent,
    };
    let agent = || Child::spawn(&account, XFER.as_ref(), &["agent", "--stdio"]);

    let source = WindowsPushSource::resolve(local.as_os_str(), "".as_ref())?;
    let (job, retry) = chain
        .open_push(&account, &source, "lab", "two-chunks", None, principals)
        .unwrap();
    assert_eq!(retry, Retry::Transfer);
    let prepared = job
        .prepare_push(&source, "lab", principals, "two-chunks", None)
        .unwrap();
    let (_, status) = prepared
        .transfer_over_child(agent()?, Stage::Greeting.deadline())
        .unwrap();
    assert!(matches!(status, PushStatus::Complete(Ok(()))), "{status:?}");
    let published = account
        .profile()
        .join(".xfer-agent")
        .join("root")
        .join("two-chunks");
    assert_eq!(blake3::hash(&fs::read(published)?), digest);

    let returned = index.join("two-chunks-returned");
    let destination = WindowsPullDestination::resolve(returned.as_os_str(), "".as_ref())?;
    let (job, retry) = chain
        .open_pull(&account, &destination, "lab", "two-chunks", None)
        .unwrap();
    assert_eq!(retry, Retry::Transfer);
    let pull = job
        .new_pull(&destination, "lab", principals, "two-chunks", None)
        .unwrap();
    let (_, result) = pull.transfer_over_child(agent()?, Stage::Greeting.deadline());
    let (received, shutdown) = result.unwrap();
    shutdown?;
    assert_eq!(received, *digest.as_bytes());
    assert_eq!(blake3::hash(&fs::read(returned)?), digest);
    Ok(())
}
