#![cfg(windows)]

use lucifer_xfer::windows_account::{Account, generate_push_principals};
use std::{env, path::Path, process::Command};

#[test]
fn account_ignores_environment_overrides() {
    const CHILD_VERIFIED: i32 = 42;
    const PROFILE: &str = "XFER_TEST_EXPECTED_PROFILE";
    const SID: &str = "XFER_TEST_EXPECTED_SID";
    let account = Account::current().unwrap();
    let sid = account.sid();
    assert_eq!(sid[0], 1);
    assert_eq!(sid.len(), 8 + 4 * usize::from(sid[1]));
    assert!(account.profile().is_absolute());

    if let Some(expected) = env::var_os(PROFILE) {
        assert_eq!(account.profile(), Path::new(&expected));
        assert_eq!(format!("{sid:?}"), env::var(SID).unwrap());
        std::process::exit(CHILD_VERIFIED);
    }

    let decoy = account.profile().join("xfer-decoy");
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", "account_ignores_environment_overrides"])
        .env(PROFILE, account.profile())
        .env(SID, format!("{sid:?}"))
        .env("USERPROFILE", &decoy)
        .env("HOME", &decoy)
        .env("HOMEDRIVE", "Z:")
        .env("HOMEPATH", r"\xfer-decoy")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(CHILD_VERIFIED));
}

#[test]
#[ignore = "reports the deployment policy for the current Windows account"]
fn check_current_profile() {
    use lucifer_xfer::windows_volume::{IndexChain, ProfileChain, ProfileError};

    let account = Account::current().unwrap();
    let report = |name: &str, error| match error {
        ProfileError::Acl(location, error)
            if error.kind() == std::io::ErrorKind::PermissionDenied
                && error.raw_os_error().is_none() =>
        {
            println!(
                "\n::warning::Current profile rejected by ACL policy for {name} at {location:?} ({error})"
            );
        }
        error => panic!("Current profile check for {name} failed at {error:?}"),
    };
    match ProfileChain::open(&account) {
        Ok(chain) => {
            assert_eq!(
                chain.ancestor_count() + 1,
                account.profile().components().count()
            );
            println!("Current profile ancestors and private .xfer-agent accepted");
        }
        Err(ProfileError::MissingAgentDirectory) => {
            println!("Current profile ancestors accepted, .xfer-agent absent");
        }
        Err(error) => report(".xfer-agent", error),
    }
    match IndexChain::open(&account) {
        Ok(_) => println!("Current profile ancestors and private .xfer accepted"),
        Err(ProfileError::MissingIndexDirectory) => {
            println!("Current profile ancestors accepted, .xfer absent");
        }
        Err(error) => report(".xfer", error),
    }
}

#[test]
fn generated_push_principals_are_distinct_nonzero_and_fresh() {
    let first = generate_push_principals().unwrap();
    let second = generate_push_principals().unwrap();
    for pair in [&first, &second] {
        assert_ne!(pair.initiator, [0; 16]);
        assert_ne!(pair.agent, [0; 16]);
        assert_ne!(pair.initiator, pair.agent);
    }
    assert_ne!(first.initiator, second.initiator);
    assert_ne!(first.agent, second.agent);
}
