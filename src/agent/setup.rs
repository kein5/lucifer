//! Account setup is separate from serving transfers. Publish only complete configurations.
use super::{
    Access, AgentRoot, PushPrincipals,
    account::{checked_home, passwd_home},
};
use crate::linux::{create_private, lookup, nonce, reopen_private, validate_directory};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Write},
    os::fd::AsRawFd,
    path::Path,
};

const ACCOUNT: &CStr = c".xfer-agent";
const STAGING: &CStr = c".xfer-agent.setup";

pub struct Configuration {
    pub access: Access,
    pub(crate) ids: PushPrincipals,
}

fn context(name: &str) -> impl FnOnce(io::Error) -> io::Error + '_ {
    move |e| io::Error::new(e.kind(), format!("{name}: {e}"))
}

fn existing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

pub(crate) fn inspect(dir: &File) -> io::Result<Configuration> {
    validate_directory(dir).map_err(context(".xfer-agent (owner, 0700)"))?;
    let root = lookup(dir, c"root", libc::O_DIRECTORY).map_err(context("root"))?;
    validate_directory(&root).map_err(context("root (owner, 0700)"))?;
    let ids = PushPrincipals::from_account(dir)
        .map_err(context("principals (single link, owner, 0600, valid IDs)"))?;
    let access = AgentRoot::from_account(dir)
        .map_err(context("access (single link, owner, 0600, valid policy)"))?
        .access;
    Ok(Configuration { access, ids })
}

fn mkdir(parent: &File, name: &CStr) -> io::Result<File> {
    // SAFETY: both arguments remain valid for mkdirat.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = lookup(parent, name, libc::O_DIRECTORY)?;
    validate_directory(&dir)?;
    Ok(dir)
}

fn publish(parent: &File, from: &CStr, to: &CStr) -> io::Result<()> {
    let fd = parent.as_raw_fd();
    // SAFETY: both names are single components in the pinned directory.
    if unsafe { libc::renameat2(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    parent.sync_all()
}

fn save(dir: &File, name: &CStr, ids: &PushPrincipals) -> io::Result<()> {
    let mut file = create_private(dir, name)?;
    file.write_all(&ids.initiator)?;
    file.write_all(&ids.agent)?;
    file.sync_all()
}

pub fn owner(request: Option<Access>, confirm: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let path = passwd_home()?;
    // SAFETY: geteuid takes no arguments.
    eprintln!(
        "Effective uid {}, account directory {:?}",
        unsafe { libc::geteuid() },
        path.join(".xfer-agent")
    );
    configure(&checked_home(&path)?, request, confirm)
}

fn configure(
    home: &File,
    request: Option<Access>,
    confirm: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if existing(lookup(home, STAGING, libc::O_PATH))
        .map_err(context(".xfer-agent.setup"))?
        .is_some()
    {
        return Err(io::Error::other(
            ".xfer-agent.setup exists: inspect interrupted setup before retrying",
        ));
    }
    if let Some(dir) =
        existing(lookup(home, ACCOUNT, libc::O_DIRECTORY)).map_err(context(".xfer-agent"))?
    {
        let config = inspect(&dir)?;
        eprintln!("Existing access: {}", config.access.label());
        if request.is_some_and(|r| r != config.access) {
            return Err(io::Error::other("access differs, refusing to replace"));
        }
        return Ok(());
    }
    let access = request.ok_or_else(|| io::Error::other(".xfer-agent missing"))?;
    eprintln!(
        "No configuration. Grant {} under root to everyone using this SSH account (read = download, create = upload new files).",
        access.label()
    );
    confirm()?;
    let home = lookup(home, c".", libc::O_DIRECTORY)?;
    let dir = mkdir(&home, STAGING).map_err(context(".xfer-agent.setup"))?;
    mkdir(&dir, c"root").map_err(context("root"))?.sync_all()?;
    let ids = PushPrincipals::decode(&[nonce()?.to_be_bytes(), nonce()?.to_be_bytes()].concat())?;
    save(&dir, c"principals", &ids).map_err(context("principals"))?;
    let mut policy = create_private(&dir, c"access").map_err(context("access"))?;
    writeln!(policy, "{}", access.label())?;
    policy.sync_all()?;
    dir.sync_all()?;
    inspect(&dir)?;
    publish(&home, STAGING, ACCOUNT).map_err(context(".xfer-agent"))
}

pub fn import(
    home: &Path,
    alias: &str,
    config: Configuration,
    confirm: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let name = CString::new(format!("principals-{}", blake3::hash(alias.as_bytes())))?;
    let temp = CString::new(format!("{}.setup", name.to_str().unwrap()))?;
    eprintln!(
        "SSH alias {alias}, remote access {}, local target {:?}",
        config.access.label(),
        home.join(".xfer").join(name.to_str().unwrap())
    );
    let parent = checked_home(home)?;
    let dir = existing(lookup(&parent, c".xfer", libc::O_DIRECTORY)).map_err(context(".xfer"))?;
    if let Some(dir) = &dir {
        validate_directory(dir).map_err(context(".xfer (owner, 0700)"))?;
        if existing(lookup(dir, &temp, libc::O_PATH))?.is_some() {
            return Err(io::Error::other(
                "interrupted import: inspect the .setup file",
            ));
        }
        if let Some(file) = existing(reopen_private(dir, &name, libc::O_RDONLY))
            .map_err(context("local principals"))?
        {
            let old = PushPrincipals::read(file).map_err(context("local principals"))?;
            if old.initiator != config.ids.initiator || old.agent != config.ids.agent {
                return Err(io::Error::other(
                    "different principals for this alias, refusing to replace",
                ));
            }
            eprintln!("Already imported, unchanged.");
            return Ok(());
        }
    }
    eprintln!("No local pair. Import IDs for {alias}?");
    confirm()?;
    let dir = match dir {
        Some(d) => d,
        None => crate::initiator::open_index_directory(home)?,
    };
    save(&dir, &temp, &config.ids).map_err(context("local principals.setup"))?;
    publish(&dir, &temp, &name).map_err(context("local principals"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };

    #[test]
    fn competing_setup_preserves_the_account_created_during_confirmation() -> io::Result<()> {
        let path =
            fs::canonicalize(std::env::temp_dir())?.join(format!("xfer-competing-{:x}", nonce()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let home = checked_home(&path)?;
        let account = path.join(".xfer-agent");
        let mut original = Vec::new();
        let result = configure(&home, Some(Access::ReadCreate), || {
            configure(&home, Some(Access::Create), || Ok(()))?;
            original = fs::read(account.join("principals"))?;
            assert_eq!(original.len(), 32);
            Ok(())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(account.join("access"))?, b"create\n");
        assert_eq!(fs::read(account.join("principals"))?, original);
        assert!(path.join(".xfer-agent.setup").is_dir());
        assert!(configure(&home, None, || panic!("unexpected confirmation")).is_err());
        fs::remove_dir_all(path)
    }

    #[test]
    fn consent_and_repeat_never_replace_an_existing_pair() -> io::Result<()> {
        let path =
            fs::canonicalize(std::env::temp_dir())?.join(format!("xfer-setup-{:x}", nonce()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let home = checked_home(&path)?;
        let access = Some(Access::Create);
        let cancel = || Err(io::Error::other("cancel"));
        let unexpected = || panic!("unexpected confirmation");
        assert!(configure(&home, access, cancel).is_err());
        assert_eq!(fs::read_dir(&path)?.count(), 0);
        mkdir(&home, STAGING)?;
        assert!(configure(&home, access, unexpected).is_err());
        fs::remove_dir(path.join(".xfer-agent.setup"))?;
        configure(&home, access, || Ok(()))?;
        let dir = lookup(&home, ACCOUNT, libc::O_DIRECTORY)?;
        let original = inspect(&dir)?;
        configure(&home, access, unexpected)?;
        configure(&home, None, unexpected)?;
        assert!(configure(&home, Some(Access::ReadCreate), unexpected).is_err());
        assert_eq!(inspect(&dir)?.ids.initiator, original.ids.initiator);
        assert!(import(&path, "lab", original, cancel).is_err());
        assert!(!path.join(".xfer").exists());
        import(&path, "lab", inspect(&dir)?, || Ok(()))?;
        import(&path, "lab", inspect(&dir)?, unexpected)?;
        let mut conflict = inspect(&dir)?;
        conflict.ids.agent[0] ^= 1;
        assert!(import(&path, "lab", conflict, unexpected).is_err());
        import(&path, "lab", inspect(&dir)?, unexpected)?;
        fs::remove_file(path.join(".xfer-agent/access"))?;
        symlink("principals", path.join(".xfer-agent/access"))?;
        assert!(configure(&home, access, unexpected).is_err());
        fs::remove_dir_all(path)
    }

    #[test]
    fn competing_import_keeps_the_first_pair_and_isolates_other_aliases() -> io::Result<()> {
        use crate::initiator::imported_principals;

        let path =
            fs::canonicalize(std::env::temp_dir())?.join(format!("xfer-import-{:x}", nonce()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let config = |initiator, agent| Configuration {
            access: Access::ReadCreate,
            ids: PushPrincipals {
                initiator: [initiator; 16],
                agent: [agent; 16],
            },
        };
        let result = import(&path, "lab", config(3, 4), || {
            import(&path, "lab", config(1, 2), || Ok(()))
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        let staging = path
            .join(".xfer")
            .join(format!("principals-{}.setup", blake3::hash(b"lab")));
        assert!(staging.is_file());
        let unexpected = || panic!("unexpected confirmation");
        assert!(import(&path, "lab", config(1, 2), unexpected).is_err());
        assert!(imported_principals(&path, "other")?.is_none());
        import(&path, "other", config(3, 4), || Ok(()))?;
        import(&path, "other", config(3, 4), unexpected)?;
        for ids in [config(1, 4), config(3, 2)] {
            assert!(import(&path, "other", ids, unexpected).is_err());
        }
        for (alias, initiator, agent) in [("lab", 1, 2), ("other", 3, 4)] {
            let pair = imported_principals(&path, alias)?.unwrap();
            assert_eq!(pair.initiator, [initiator; 16]);
            assert_eq!(pair.agent, [agent; 16]);
        }
        fs::remove_dir_all(path)
    }
}
