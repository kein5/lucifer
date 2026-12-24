use std::{fs::File, io, os::fd::AsRawFd};

pub(super) fn query(parent: &File, bytes: u128, new_inodes: u64) -> io::Result<()> {
    const USRQUOTA: libc::c_int = 0;
    // SAFETY: dqblk consists entirely of integer fields.
    let mut record: libc::dqblk = unsafe { std::mem::zeroed() };
    // SAFETY: Q_GETQUOTA writes one dqblk. Both the parent and output
    // buffer stay live for the syscall. geteuid has no preconditions.
    let result = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            parent.as_raw_fd(),
            libc::QCMD(libc::Q_GETQUOTA, USRQUOTA),
            libc::geteuid(),
            &mut record,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    require_quota(&record, bytes, new_inodes)
}

/// A new job adds a stage and a journal.
pub(super) fn query_new_job(parent: &File, bytes: u128) -> io::Result<()> {
    query(parent, bytes, 2)
}

// Only absence or an unsupported query permits skipping the effective-user check.
pub(super) fn allow_unavailable(error: io::Error) -> io::Result<()> {
    match error.raw_os_error() {
        Some(libc::ESRCH | libc::ENOSYS | libc::EOPNOTSUPP) => Ok(()),
        _ => Err(error),
    }
}

fn require_quota(record: &libc::dqblk, bytes: u128, new_inodes: u64) -> io::Result<()> {
    let needed = libc::QIF_LIMITS | libc::QIF_USAGE;
    if record.dqb_valid & needed != needed {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Linux reports space used in bytes and quota limits in 1 KiB blocks.
    // Do not rely on a soft-limit grace period lasting through publication.
    let total = u128::from(record.dqb_curspace) + bytes;
    let files = u128::from(record.dqb_curinodes) + u128::from(new_inodes);
    for (blocks, inodes) in [
        (record.dqb_bhardlimit, record.dqb_ihardlimit),
        (record.dqb_bsoftlimit, record.dqb_isoftlimit),
    ] {
        if (blocks != 0 && total > u128::from(blocks) * 1024)
            || (inodes != 0 && files > u128::from(inodes))
        {
            return Err(io::Error::from_raw_os_error(libc::EDQUOT));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_counts_usage_metadata_and_both_new_inodes() {
        let mut record = libc::dqblk {
            dqb_bhardlimit: 2,
            dqb_bsoftlimit: 0,
            dqb_curspace: 1023,
            dqb_ihardlimit: 5,
            dqb_isoftlimit: 0,
            dqb_curinodes: 3,
            dqb_btime: 0,
            dqb_itime: 0,
            dqb_valid: libc::QIF_ALL,
        };
        require_quota(&record, 1025, 2).unwrap();
        let denied = |r: &libc::dqblk, n| {
            assert_eq!(
                require_quota(r, n, 2).unwrap_err().raw_os_error(),
                Some(libc::EDQUOT)
            )
        };
        denied(&record, 1026);
        record.dqb_bsoftlimit = 1;
        denied(&record, 2);
        record.dqb_isoftlimit = 4;
        require_quota(&record, 0, 0).unwrap();
        denied(&record, 0);
        record.dqb_isoftlimit = 0;
        record.dqb_curinodes = u64::MAX;
        denied(&record, 0);
        record.dqb_ihardlimit = 0;
        record.dqb_bhardlimit = 0;
        record.dqb_bsoftlimit = 0;
        require_quota(&record, u128::from(u64::MAX), 2).unwrap();
        for missing in [
            libc::QIF_SPACE,
            libc::QIF_INODES,
            libc::QIF_BLIMITS,
            libc::QIF_ILIMITS,
        ] {
            record.dqb_valid = libc::QIF_ALL & !missing;
            assert_eq!(
                require_quota(&record, 0, 2).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "missing quota field {missing:#x}"
            );
        }
    }
}
