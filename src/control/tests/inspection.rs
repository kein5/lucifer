use super::*;

const FEATURE: &[u8] = b"XFER\x01\x41";

use crate::layout::{Layout, MAX_SIZE};
use inspect::{Refusal, Remote, request as inspect_remote};

const IDS: PushPrincipals = PushPrincipals {
    initiator: [1; 16],
    agent: [2; 16],
};

#[test]
fn inspect_binds_denial_before_destination_lookup() -> io::Result<()> {
    let dir = private_dir_in_cwd("inspect-denial")?;
    let account = private_root(&dir, b"data")?;
    crate::linux::create_private(&account, c"principals")?
        .write_all(&[[1; 16], [2; 16]].concat())?;
    for name in ["data", "missing/child"] {
        let mut input = Vec::new();
        write_frame(&mut input, FEATURE)?;
        let mut body = vec![9; 16];
        body.push(1);
        body.extend([1; 16]);
        body.extend([2; 16]);
        body.extend(5u64.to_be_bytes());
        body.extend(name.as_bytes());
        write_frame(&mut input, &body)?;
        let mut output = Vec::new();
        serve_from(input.as_slice(), &mut output, || account.try_clone()).unwrap();
        let mut frames = output.as_slice();
        assert_eq!(read_frame(&mut frames)?, FEATURE);
        assert_eq!(read_frame(&mut frames)?, [&[9; 16][..], &[1, 1]].concat());
        assert!(frames.is_empty());
    }
    Ok(())
}

#[test]
fn inspect_reports_size_and_collision_only_to_matching_principals() -> io::Result<()> {
    let dir = private_dir_in_cwd("inspect-account")?;
    let account = private_root(&dir, b"abc")?;
    fs::write(dir.0.join("access"), b"read-create\n")?;
    crate::linux::create_private(&account, c"principals")?
        .write_all(&[[1; 16], [2; 16]].concat())?;
    let check = |ids: &PushPrincipals, remote, name: &str| {
        let (server, result) = exchange(&account, |stream| {
            inspect_remote(&mut &*stream, &mut &*stream, ids, remote, name)
        })?;
        server.unwrap();
        result.map(|outcome| outcome.map(Layout::size))
    };
    let push = Remote::Push(Layout::new(5).unwrap());
    assert_eq!(check(&IDS, Remote::Pull, "data")?, Ok(3));
    assert_eq!(check(&IDS, push, "new")?, Ok(5));
    assert_eq!(check(&IDS, push, "data")?, Err(Refusal::Collision));
    assert_eq!(check(&IDS, Remote::Pull, "missing")?, Err(Refusal::Missing));
    for stale in [
        PushPrincipals {
            initiator: [3; 16],
            ..IDS
        },
        PushPrincipals {
            agent: [3; 16],
            ..IDS
        },
    ] {
        for remote in [Remote::Pull, push] {
            assert_eq!(check(&stale, remote, "data")?, Err(Refusal::Principals));
        }
    }
    fs::create_dir(dir.0.join("root/folder"))?;
    assert_eq!(
        check(&IDS, Remote::Pull, "folder")?,
        Err(Refusal::UnsupportedSource)
    );
    assert_eq!(fs::read_dir(&dir.0)?.count(), 3);
    assert_eq!(fs::read_dir(dir.0.join("root"))?.count(), 2);
    assert_eq!(fs::read(dir.0.join("root/data"))?, b"abc");
    fs::remove_file(dir.0.join("access"))?;
    assert_eq!(check(&IDS, Remote::Pull, "missing")?, Err(Refusal::Setup));
    Ok(())
}

#[test]
fn malformed_inspections_never_open_the_account() -> io::Result<()> {
    for (operation, size, name) in [(1, MAX_SIZE + 1, "data"), (1, 0, "../data"), (3, 0, "data")] {
        let mut input = Vec::new();
        write_frame(&mut input, FEATURE)?;
        let mut body = vec![9; 16];
        body.push(operation);
        body.extend(IDS.initiator);
        body.extend(IDS.agent);
        body.extend(size.to_be_bytes());
        body.extend(name.as_bytes());
        write_frame(&mut input, &body)?;
        assert!(
            matches!(serve_from(input.as_slice(), io::sink(), || panic!("opened account")),
            Err(AgentError::Exchange(e)) if e.kind() == ErrorKind::InvalidData)
        );
    }
    Ok(())
}

#[test]
fn inspection_requires_exact_hello_and_bound_reply() -> io::Result<()> {
    for (remote, limit) in [
        (Remote::Pull, inspect::MAX_PULL_NAME),
        (
            Remote::Push(Layout::new(0).unwrap()),
            inspect::MAX_PUSH_NAME,
        ),
    ] {
        let mut output = Vec::new();
        let error = inspect_remote(
            &mut io::empty(),
            &mut output,
            &IDS,
            remote,
            &"a".repeat(limit + 1),
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(output.is_empty());
    }
    let mut legacy = Vec::new();
    write_frame(&mut legacy, HELLO)?;
    let mut sent = Vec::new();
    let push = Remote::Push(Layout::new(5).unwrap());
    let error = inspect_remote(&mut legacy.as_slice(), &mut sent, &IDS, push, "new").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    let mut frames = sent.as_slice();
    assert_eq!(read_frame(&mut frames)?, FEATURE);
    assert!(frames.is_empty());

    for (index, status) in [(0, 0), (0, 1), (16, 0), (25, 0)] {
        let (mut peer, client) = UnixStream::pair()?;
        client.set_read_timeout(Some(Duration::from_secs(10)))?;
        peer.set_read_timeout(Some(Duration::from_secs(10)))?;
        std::thread::scope(|scope| -> io::Result<()> {
            scope.spawn(move || {
                assert_eq!(read_frame(&mut peer).unwrap(), FEATURE);
                write_frame(&mut peer, FEATURE).unwrap();
                let request = read_frame(&mut peer).unwrap();
                let mut response = request[..17].to_vec();
                response.push(status);
                if status == 0 {
                    response.extend(5u64.to_be_bytes());
                }
                response[index] ^= if index == 16 { 3 } else { 1 };
                write_frame(&mut peer, &response).unwrap();
            });
            let error = inspect_remote(&mut &client, &mut &client, &IDS, push, "new").unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            Ok(())
        })?;
    }
    Ok(())
}
