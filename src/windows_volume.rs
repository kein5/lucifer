//! Bind a drive letter to a local NTFS root by GUID and open one child at a time
//! by its exact long name. Callers must retain ancestors and check permissions
//! before using a child for transfer (docs/windows-020.md, Resolve steps 1, 3 and 4).

#[cfg(windows)]
pub(crate) use native::require_absent_beneath;
#[cfg(all(windows, test))]
pub(crate) use native::{serve_test_pull, serve_test_push};

mod capacity;
mod listing;

#[cfg(windows)]
pub use native::{
    AgentConfiguration, AgentDirectoryError, ChildKind, IndexChain, InspectError, LockedJob,
    LockedReceiverParent, OpenPullError, OpenPushError, ParentLock, PendingJob, PlanPushError,
    PrepareInspectError, PreparedPush, ProfileChain, ProfileError, ProfileLocation,
    PullDestinationChain, RecoverPullError, RecoveredPull, ResumePull, ResumePullError,
    StartedPull, TransferPushError, VolumeRoot, inspect_local_destination, inspect_over_ssh,
    open_child, open_private_child,
};
#[cfg(windows)]
pub use native::{NewPull, NewPullError};
#[cfg(windows)]
pub use native::{PushDestination, PushRoot, QueryPushError, ReceivePushError};
#[cfg(windows)]
pub use native::{SourceStamp, StageFile, create_private_file, recheck_final};
#[cfg(windows)]
pub use native::{create_metadata_directory, open_metadata_directory};

const FILE_DEVICE_DISK: u32 = 0x7;
const FILE_REMOTE_DEVICE: u32 = 0x10;

fn drive_letter(drive: u8) -> Option<u8> {
    drive
        .is_ascii_alphabetic()
        .then(|| drive.to_ascii_uppercase())
}

fn until_nul(buffer: &[u16]) -> Option<&[u16]> {
    let end = buffer.iter().position(|&unit| unit == 0)?;
    Some(&buffer[..end])
}

fn volume_name(path: &[u16]) -> Option<&[u16]> {
    let text = String::from_utf16(path).ok()?;
    let guid = text.strip_prefix(r"\\?\Volume{")?.strip_suffix(r"}\")?;
    let canonical = guid.len() == 36
        && guid.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    canonical.then(|| &path[4..path.len() - 1])
}

fn same_device(drive: &[u16], volume: &[u16]) -> bool {
    matches!(
        (until_nul(drive), until_nul(volume)),
        (Some(drive), Some(volume)) if !drive.is_empty() && drive == volume
    )
}

fn local_disk(device_type: u32, characteristics: u32) -> bool {
    device_type == FILE_DEVICE_DISK && characteristics & FILE_REMOTE_DEVICE == 0
}

fn ntfs(name: &[u16]) -> bool {
    name.iter().copied().eq("NTFS".encode_utf16())
}

fn file_identity(volume_serial: u64, file_id: [u8; 16], internal: u64) -> Option<[u8; 16]> {
    let reference = u64::try_from(u128::from_le_bytes(file_id)).ok()?;
    (reference == internal)
        .then(|| ((u128::from(volume_serial) << 64) | u128::from(reference)).to_be_bytes())
}

#[cfg(windows)]
mod native {
    #[cfg(test)]
    pub(crate) use child::tests::{serve_test_pull, serve_test_push};
    mod agent_push;
    mod child;
    mod new_pull;
    mod staging;
    pub use agent_push::{PushDestination, PushRoot, QueryPushError, ReceivePushError};
    pub use child::{
        ChildKind, SourceStamp, StageFile, create_private_file, open_child, open_private_child,
        recheck_final,
    };
    pub use child::{create_metadata_directory, open_metadata_directory};
    pub use new_pull::{NewPull, NewPullError};

    use super::capacity::FullSizeInformation;
    use super::{drive_letter, local_disk, ntfs, same_device, until_nul, volume_name};
    use crate::{
        account_format::{Access, PushPrincipals},
        control::inspect::{MAX_PULL_NAME, MAX_PUSH_NAME, Refusal, Remote},
        job_format::{self, JobState},
        layout::Layout,
        manifest::Manifest,
        recovery::{
            checkpoint::{
                batch::{Attempt, ReceiveError, RequestBudget},
                publication::{
                    self, journal_io,
                    stage_record::{self, ReceiverHeader},
                },
            },
            journal::receiver,
            readback,
            reconcile::{Action, Binding, Direction, Record, reconcile},
        },
        sender::{
            OfferError, SourceError,
            windows::{RootedSource, StdioError},
        },
        windows_account::{Account, generate_push_principals, random_bytes},
        windows_acl::{require_ancestor_acl, require_private_acl},
    };
    use std::{
        ffi::{OsString, c_void},
        fs::{File, OpenOptions},
        io::{self, Write},
        os::windows::{
            ffi::OsStringExt,
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsHandle, AsRawHandle, BorrowedHandle, RawHandle},
        },
        path::Path,
        ptr::null_mut,
    };

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_TRAVERSE: u32 = 0x0020;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FS_DEVICE_INFORMATION: i32 = 4;
    const FILE_FS_FULL_SIZE_INFORMATION: i32 = 7;
    const MAX_PATH: usize = 260;
    const DOS_TARGETS_CAPACITY: usize = 4096;

    #[repr(C)]
    struct IoStatusBlock {
        status: isize,
        information: usize,
    }

    #[repr(C)]
    struct FsDeviceInformation {
        device_type: u32,
        characteristics: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetVolumeNameForVolumeMountPointW(mount: *const u16, name: *mut u16, len: u32) -> i32;
        fn QueryDosDeviceW(device: *const u16, targets: *mut u16, len: u32) -> u32;
        fn GetVolumeInformationByHandleW(
            file: RawHandle,
            name: *mut u16,
            name_len: u32,
            serial: *mut u32,
            component_len: *mut u32,
            flags: *mut u32,
            file_system: *mut u16,
            file_system_len: u32,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryVolumeInformationFile(
            file: RawHandle,
            status: *mut IoStatusBlock,
            information: *mut c_void,
            len: u32,
            class: i32,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }

    /// Holds the exclusive lock for one destination parent.
    #[must_use = "dropping the guard releases the parent lock"]
    #[derive(Debug)]
    pub struct ParentLock {
        file: File,
    }

    impl ParentLock {
        const NAME: &'static str = "lock";

        /// Lock the existing private `lock` file without waiting. Under lock,
        /// recheck its name, ID, ACL and link count and require an empty file.
        /// The caller must retain the trusted `.lucifer` directory and its
        /// ancestors while the guard is held.
        pub fn try_acquire(metadata: BorrowedHandle<'_>, account: &Account) -> io::Result<Self> {
            let file = open_private_child(metadata, Self::NAME, ChildKind::File, account)?;
            file.try_lock()?;
            let guard = Self { file };
            guard.recheck(metadata, account)?;
            Ok(guard)
        }

        fn recheck(&self, metadata: BorrowedHandle<'_>, account: &Account) -> io::Result<()> {
            recheck_final(metadata, Self::NAME, &self.file, account)?;
            if self.file.metadata()?.len() != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }

        /// Lock first, then verify that the trusted parent's private `.lucifer`
        /// still names `metadata`. Keep the directory and its ancestors open
        /// while holding the guard.
        pub fn try_acquire_checked(
            parent: BorrowedHandle<'_>,
            metadata: &File,
            account: &Account,
        ) -> io::Result<Self> {
            let guard = Self::try_acquire(metadata.as_handle(), account)?;
            child::recheck_metadata_directory(parent, metadata, account)?;
            Ok(guard)
        }
    }

    impl Drop for ParentLock {
        fn drop(&mut self) {
            let _ = self.file.unlock();
        }
    }

    /// Check a local pull destination without creating transfer records.
    /// Check again under the receiver lock before transferring.
    pub fn inspect_local_destination(path: &Path, account: &Account) -> io::Result<()> {
        let (drive, name) =
            crate::windows_path::resolve_local(path)?.ok_or(io::ErrorKind::InvalidInput)?;
        if !name.contains('/') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let root = VolumeRoot::open(drive)?;
        require_absent_beneath(root.as_handle(), &name, account)
    }

    pub(crate) fn require_absent_beneath(
        anchor: BorrowedHandle<'_>,
        name: &str,
        account: &Account,
    ) -> io::Result<()> {
        let mut parts = name.split('/');
        let leaf = parts.next_back().ok_or(io::ErrorKind::InvalidInput)?;
        let Some(directory) = parts.next_back() else {
            return child::require_absent(anchor, leaf);
        };
        let ancestors = open_ancestors(anchor, parts)?;
        let held = ancestors.last().map_or(anchor, AsHandle::as_handle);
        let parent = open_private_child(held, directory, ChildKind::Directory, account)?;
        child::require_absent(parent.as_handle(), leaf)
    }

    fn open_ancestors<'n>(
        anchor: BorrowedHandle<'_>,
        parts: impl Iterator<Item = &'n str>,
    ) -> io::Result<Vec<File>> {
        let mut ancestors = Vec::<File>::new();
        for part in parts {
            let parent = ancestors.last().map_or(anchor, AsHandle::as_handle);
            ancestors.push(open_child(parent, part, ChildKind::Directory)?);
        }
        Ok(ancestors)
    }

    /// The volume root and directories held above a local pull destination's parent.
    pub struct PullDestinationChain {
        root: VolumeRoot,
        ancestors: Vec<File>,
        parent: String,
        leaf: String,
    }

    impl PullDestinationChain {
        /// Hold every directory above the destination's parent. A file
        /// directly under the volume root is `InvalidInput`.
        pub fn open(destination: &job_format::WindowsPullDestination) -> io::Result<Self> {
            let (drive, name) = crate::windows_path::resolve_local(destination.path())?
                .ok_or(io::ErrorKind::InvalidInput)?;
            let mut parts = name.split('/');
            let leaf = parts.next_back().ok_or(io::ErrorKind::InvalidInput)?;
            let parent = parts.next_back().ok_or(io::ErrorKind::InvalidInput)?;
            let root = VolumeRoot::open(drive)?;
            let ancestors = open_ancestors(root.as_handle(), parts)?;
            Ok(Self {
                root,
                ancestors,
                parent: parent.to_owned(),
                leaf: leaf.to_owned(),
            })
        }

        pub fn leaf(&self) -> &str {
            &self.leaf
        }

        /// Lock the private destination parent without waiting. Its `.lucifer/lock`
        /// must already exist. Contention is `WouldBlock`.
        pub fn lock<'a>(&'a self, account: &'a Account) -> io::Result<LockedReceiverParent<'a>> {
            LockedReceiverParent::open(self.anchor(), &self.parent, account)
        }

        /// Lock the existing private parent for a new pull. Create missing
        /// `.lucifer/lock` metadata as needed. Contention is `WouldBlock`.
        pub fn lock_for_new_pull<'a>(
            &'a self,
            account: &'a Account,
        ) -> io::Result<LockedReceiverParent<'a>> {
            LockedReceiverParent::open_or_create(self.anchor(), &self.parent, account)
        }

        fn anchor(&self) -> BorrowedHandle<'_> {
            self.ancestors
                .last()
                .map_or(self.root.as_handle(), AsHandle::as_handle)
        }
    }

    /// An existing private destination parent and its locked metadata directory.
    #[must_use = "dropping the receiver releases the parent lock"]
    pub struct LockedReceiverParent<'a> {
        lock: ParentLock,
        metadata: File,
        parent: File,
        id: [u8; 16],
        anchor: BorrowedHandle<'a>,
        name: &'a str,
        account: &'a Account,
    }

    enum PublicationCheck {
        Recovery,
        Query,
        ClassifyPull,
        FinishPull,
    }

    enum ReceiverMetadata {
        Existing,
        Initialize,
    }

    fn append_receipt(
        mut journal: &File,
        prefix: &[u8],
        torn: bool,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        use std::io::{Seek, SeekFrom};

        let checksum = blake3::Hasher::new()
            .update(prefix)
            .update(b"LCR1")
            .finalize();
        let receipt = [b"LCR1".as_slice(), checksum.as_bytes()].concat();
        let end = prefix.len() as u64;
        if end + receipt.len() as u64 > journal_io::max_journal_bytes() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        if torn {
            journal.set_len(end)?;
            sync(journal)?;
        }
        journal.seek(SeekFrom::Start(end))?;
        journal.write_all(&receipt)
    }

    impl<'a> LockedReceiverParent<'a> {
        /// Open one directory below a trusted anchor. Retain its ancestors
        /// until the receiver drops. Missing metadata never starts a new job.
        pub fn open(
            anchor: BorrowedHandle<'a>,
            name: &'a str,
            account: &'a Account,
        ) -> io::Result<Self> {
            Self::acquire(anchor, name, account, ReceiverMetadata::Existing)
        }

        /// Like [`Self::open`], but create a missing private `.lucifer` and
        /// empty `lock` under the existing private parent. Existing entries
        /// pass the same checks as `open` and are never replaced. A failed
        /// check can leave a created entry behind empty.
        pub fn open_or_create(
            anchor: BorrowedHandle<'a>,
            name: &'a str,
            account: &'a Account,
        ) -> io::Result<Self> {
            Self::acquire(anchor, name, account, ReceiverMetadata::Initialize)
        }

        fn acquire(
            anchor: BorrowedHandle<'a>,
            name: &'a str,
            account: &'a Account,
            mode: ReceiverMetadata,
        ) -> io::Result<Self> {
            let parent = open_private_child(anchor, name, ChildKind::Directory, account)?;
            let metadata = match mode {
                ReceiverMetadata::Existing => open_metadata_directory(parent.as_handle(), account)?,
                ReceiverMetadata::Initialize => {
                    let metadata = match create_metadata_directory(parent.as_handle(), account) {
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                            open_metadata_directory(parent.as_handle(), account)?
                        }
                        created => created?,
                    };
                    match create_private_file(metadata.as_handle(), ParentLock::NAME, account) {
                        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                            return Err(error);
                        }
                        _ => {}
                    }
                    metadata
                }
            };
            let lock = ParentLock::try_acquire_checked(parent.as_handle(), &metadata, account)?;
            let id = child::ntfs_identity(&parent)?;
            let held = Self {
                lock,
                metadata,
                parent,
                id,
                anchor,
                name,
                account,
            };
            held.recheck_parent()?;
            Ok(held)
        }

        fn recheck_parent(&self) -> io::Result<()> {
            let current =
                open_private_child(self.anchor, self.name, ChildKind::Directory, self.account)?;
            if child::ntfs_identity(&current)? != self.id {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        }

        pub fn parent_id(&self) -> &[u8; 16] {
            &self.id
        }

        pub fn parent(&self) -> BorrowedHandle<'_> {
            self.parent.as_handle()
        }

        pub fn metadata(&self) -> BorrowedHandle<'_> {
            self.metadata.as_handle()
        }

        fn recheck(&self) -> io::Result<()> {
            self.recheck_parent()?;
            child::recheck_metadata_directory(self.parent(), &self.metadata, self.account)?;
            self.lock.recheck(self.metadata(), self.account)
        }

        /// Read a snapshot for replay. Pass the authenticated job ID and keep
        /// this lock through replay and reconciliation.
        pub fn read_journal(&self, job: u128) -> io::Result<Vec<u8>> {
            self.read_job(job).map(|(bytes, _)| bytes)
        }

        fn read_job(&self, job: u128) -> io::Result<(Vec<u8>, File)> {
            self.recheck()?;
            let name = format!("job-{job:032x}");
            let file = open_private_child(self.metadata(), &name, ChildKind::Source, self.account)?;
            let bytes = journal_io::read_journal(&file)?;
            self.recheck()?;
            recheck_final(self.metadata(), &name, &file, self.account)?;
            Ok((bytes, file))
        }

        /// Pass the complete journal with the authenticated request before any stage lookup.
        /// Keep the lock through reconciliation and rehash before reuse.
        pub fn replay<'b>(
            &self,
            bytes: &'b [u8],
            request: &Binding<'_>,
        ) -> io::Result<(ReceiverHeader<'b>, receiver::Replay)> {
            self.replay_bound(bytes, request)
                .map_err(|error| match error {
                    crate::recovery::RecoveryError::Io(e) => e,
                    crate::recovery::RecoveryError::Binding(_) => io::ErrorKind::InvalidData.into(),
                })
        }

        fn replay_bound<'b>(
            &self,
            bytes: &'b [u8],
            request: &Binding<'_>,
        ) -> Result<(ReceiverHeader<'b>, receiver::Replay), crate::recovery::RecoveryError>
        {
            use crate::recovery::{RecoveryError, reconcile::BindingError};

            self.recheck()?;
            let header = stage_record::decode(bytes)?;
            if header.binding.parent != self.id || header.binding != *request {
                return Err(RecoveryError::Binding(BindingError::Conflict));
            }
            let records = receiver::replay(bytes, header.consumed, &header.manifest)?;
            Ok((header, records))
        }

        /// Inspect an unexpired journal under this lock. This returns a recovery
        /// action only. Reopen and recheck the files before applying it.
        pub fn reconcile_publication(
            &self,
            bytes: &[u8],
            request: &Binding<'_>,
        ) -> Result<Action, readback::Error> {
            let (header, replay) = self.replay(bytes, request).map_err(readback::Error::Io)?;
            self.inspect_publication(
                &header,
                replay.publication,
                request,
                PublicationCheck::Recovery,
            )
            .map(|(action, _)| action)
        }

        /// Read the bound job under this lock. Expired and future journals and
        /// push intents return Unknown. Pull intents require a final file.
        /// Reopen and recheck the files before applying the action.
        pub fn query_publication(&self, request: &Binding<'_>) -> Result<Action, readback::Error> {
            use readback::Error::Io;
            let (bytes, file) = self.read_job(request.job).map_err(Io)?;
            if !journal_io::current_journal(&file).map_err(Io)? {
                return Ok(Action::Unknown);
            }
            let (header, replay) = self.replay(&bytes, request).map_err(Io)?;
            self.inspect_publication(
                &header,
                replay.publication,
                request,
                PublicationCheck::Query,
            )
            .map(|(action, _)| action)
        }

        /// Verify a published pull and sync its receipt before returning Completed.
        /// PublishedUncertain means the final file verified but sync or revalidation failed.
        pub fn finish_pull(&self, request: &Binding<'_>) -> Result<Action, publication::Error> {
            self.finish_pull_with_sync(request, File::sync_all)
        }

        fn finish_pull_with_sync(
            &self,
            request: &Binding<'_>,
            sync: impl Fn(&File) -> io::Result<()>,
        ) -> Result<Action, publication::Error> {
            use publication::Error::{PublishedUncertain, Unknown, Verification};

            if request.direction != Direction::Pull {
                return Err(Unknown(io::ErrorKind::InvalidInput.into()));
            }
            self.recheck().map_err(Unknown)?;
            let name = format!("job-{:032x}", request.job);
            let journal =
                child::open_journal(self.metadata(), &name, self.account).map_err(Unknown)?;
            let bytes = journal_io::read_journal(&journal).map_err(Unknown)?;
            if !journal_io::current_journal(&journal).map_err(Unknown)? {
                return Ok(Action::Unknown);
            }
            let (header, replay) = self.replay(&bytes, request).map_err(Unknown)?;
            let (action, file) = self
                .inspect_publication(
                    &header,
                    replay.publication,
                    request,
                    PublicationCheck::FinishPull,
                )
                .map_err(Verification)?;
            let Some(file) = file else { return Ok(action) };
            let recheck = || {
                recheck_final(self.metadata(), &name, &journal, self.account)?;
                if !self.check_published(&header, &file)? {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                Ok(())
            };
            recheck().map_err(PublishedUncertain)?;
            if action == Action::FinishSync {
                sync(&file).map_err(PublishedUncertain)?;
                recheck().map_err(PublishedUncertain)?;
                append_receipt(
                    &journal,
                    &bytes[..replay.valid_end],
                    replay.valid_end < bytes.len(),
                    &sync,
                )
                .map_err(PublishedUncertain)?;
            }
            sync(&journal).map_err(PublishedUncertain)?;
            recheck().map_err(PublishedUncertain)?;
            Ok(Action::Completed)
        }

        fn check_published(&self, header: &ReceiverHeader<'_>, file: &File) -> io::Result<bool> {
            self.recheck()?;
            if child::inspect_stage(self.parent(), header.name, self.account)?.is_some() {
                return Ok(false);
            }
            recheck_final(self.parent(), header.binding.final_name, file, self.account)?;
            Ok(true)
        }

        fn classify_pull(&self, request: &Binding<'_>) -> Result<StartedPull, readback::Error> {
            use readback::Error::Io;
            self.recheck().map_err(Io)?;
            let name = format!("job-{:032x}", request.job);
            if child::absent(self.metadata(), &name).map_err(Io)? {
                let empty = child::absent(self.parent(), request.final_name).map_err(Io)?;
                self.recheck().map_err(Io)?;
                return Ok(if empty {
                    StartedPull::NoJournal
                } else {
                    StartedPull::Publication(Action::Unknown)
                });
            }
            let (bytes, file) = self.read_job(request.job).map_err(Io)?;
            if !journal_io::current_journal(&file).map_err(Io)? {
                return Ok(StartedPull::Publication(Action::Unknown));
            }
            let (header, replay) = self.replay(&bytes, request).map_err(Io)?;
            if replay.publication == receiver::Publication::Staging {
                let stage =
                    child::inspect_stage(self.parent(), header.name, self.account).map_err(Io)?;
                let stage_id = stage
                    .as_ref()
                    .map(child::ntfs_identity)
                    .transpose()
                    .map_err(Io)?;
                if stage_id == Some(header.identity)
                    && child::absent(self.parent(), request.final_name).map_err(Io)?
                {
                    self.recheck().map_err(Io)?;
                    return Ok(StartedPull::Staging);
                }
            }
            self.inspect_publication(
                &header,
                replay.publication,
                request,
                PublicationCheck::ClassifyPull,
            )
            .map(|(action, _)| StartedPull::Publication(action))
        }

        fn inspect_publication(
            &self,
            header: &ReceiverHeader<'_>,
            publication: receiver::Publication,
            request: &Binding<'_>,
            check: PublicationCheck,
        ) -> Result<(Action, Option<File>), readback::Error> {
            use readback::Error::Io;
            let digest = *header.manifest.file_digest();
            let record = match publication {
                receiver::Publication::Staging => return Ok((Action::Unknown, None)),
                receiver::Publication::Intent
                    if matches!(check, PublicationCheck::Query)
                        && request.direction == Direction::Push =>
                {
                    return Ok((Action::Unknown, None));
                }
                receiver::Publication::Intent => {
                    Record::Intent(header.identity, digest, &header.binding)
                }
                receiver::Publication::Receipt => {
                    Record::Receipt(header.identity, digest, &header.binding)
                }
            };
            let open_final = match check {
                PublicationCheck::FinishPull if publication == receiver::Publication::Intent => {
                    child::open_final_for_sync
                }
                _ => child::inspect_final,
            };
            let mut destination =
                open_final(self.parent(), request.final_name, self.account).map_err(Io)?;
            if matches!(
                check,
                PublicationCheck::Query | PublicationCheck::FinishPull
            ) && publication == receiver::Publication::Intent
                && destination.is_none()
            {
                return Ok((Action::Unknown, None));
            }
            let stage =
                child::inspect_stage(self.parent(), header.name, self.account).map_err(Io)?;
            let stage_id = stage
                .as_ref()
                .map(child::ntfs_identity)
                .transpose()
                .map_err(Io)?;
            let published = destination
                .as_mut()
                .map(|file| child::ntfs_identity(file).map(|id| (id, file)))
                .transpose()
                .map_err(Io)?;
            let pull_receipt = matches!(
                check,
                PublicationCheck::ClassifyPull | PublicationCheck::FinishPull
            ) && publication == receiver::Publication::Receipt;
            let replaced = stage_id.is_none()
                && published
                    .as_ref()
                    .is_some_and(|(id, _)| *id != header.identity);
            let action = match reconcile(record, stage_id, published, &header.manifest, request) {
                Ok(Action::Conflict) if pull_receipt && replaced => {
                    return Ok((Action::ReceiptIdentityMismatch, None));
                }
                Err(readback::Error::Size | readback::Error::Digest) if pull_receipt => {
                    return Ok((Action::ReceiptIntegrityMismatch, None));
                }
                other => other?,
            };
            if !matches!(action, Action::Completed | Action::FinishSync) {
                return Ok((action, None));
            }
            let file = destination.ok_or_else(|| Io(io::ErrorKind::InvalidData.into()))?;
            if !matches!(check, PublicationCheck::FinishPull)
                && !self.check_published(header, &file).map_err(Io)?
            {
                return Ok((Action::Conflict, None));
            }
            Ok((action, Some(file)))
        }
    }

    #[derive(Debug)]
    pub enum ProfileLocation {
        Root,
        Ancestor(usize),
        Profile,
        AgentDirectory,
        IndexDirectory,
    }

    #[derive(Debug)]
    pub enum ProfileError {
        MissingAgentDirectory,
        MissingIndexDirectory,
        Setup(io::Error),
        Path(io::Error),
        Open(ProfileLocation, io::Error),
        Acl(ProfileLocation, io::Error),
    }

    impl From<ProfileError> for io::Error {
        fn from(error: ProfileError) -> Self {
            match error {
                ProfileError::MissingAgentDirectory | ProfileError::MissingIndexDirectory => {
                    io::ErrorKind::NotFound.into()
                }
                ProfileError::Setup(error)
                | ProfileError::Path(error)
                | ProfileError::Open(_, error)
                | ProfileError::Acl(_, error) => error,
            }
        }
    }

    struct ProfilePath {
        root: VolumeRoot,
        ancestors: Vec<File>,
        profile: File,
    }

    /// Holds the private agent directory and all ancestors without delete sharing.
    /// The directory ACL alone cannot establish that setup completed.
    pub struct ProfileChain {
        path: ProfilePath,
        agent: File,
    }

    pub struct AgentConfiguration {
        pub access: Access,
        pub ids: PushPrincipals,
    }

    #[derive(Debug)]
    pub enum AgentDirectoryError {
        RootOpen(io::Error),
        RootAcl(io::Error),
        Setup(io::Error),
    }

    impl From<io::Error> for AgentDirectoryError {
        fn from(error: io::Error) -> Self {
            Self::Setup(error)
        }
    }

    impl From<AgentDirectoryError> for io::Error {
        fn from(error: AgentDirectoryError) -> Self {
            match error {
                AgentDirectoryError::RootOpen(error)
                | AgentDirectoryError::RootAcl(error)
                | AgentDirectoryError::Setup(error) => error,
            }
        }
    }

    impl ProfileChain {
        /// Check every ancestor before looking for an existing agent directory.
        pub fn open(account: &Account) -> Result<Self, ProfileError> {
            ProfilePath::open_verified(account)?.open_agent(account)
        }

        pub fn agent_directory(&self) -> BorrowedHandle<'_> {
            self.agent.as_handle()
        }

        /// Read the current setup without creating or repairing missing entries.
        pub fn inspect(&self, account: &Account) -> io::Result<AgentConfiguration> {
            let (config, _) = Self::inspect_directory(self.agent_directory(), account)?;
            Ok(config)
        }

        /// Return the verified root for serving a pull, or `None` for a valid
        /// create-only policy. Keep the chain open while serving.
        pub fn open_pull_root(
            &self,
            account: &Account,
        ) -> Result<Option<File>, AgentDirectoryError> {
            let (config, root) = Self::inspect_directory(self.agent_directory(), account)?;
            Ok(match config.access {
                Access::Create => None,
                Access::Read | Access::ReadCreate => Some(root),
            })
        }

        /// Answer a dry run beneath the configured root without creating,
        /// locking or reserving anything. Refuse other principals and
        /// directions the policy denies before looking up `name`.
        /// Check again before transferring.
        pub fn inspect_remote(
            &self,
            account: &Account,
            ids: &PushPrincipals,
            remote: Remote,
            name: &str,
        ) -> Result<Layout, Refusal> {
            let (config, root) = Self::inspect_directory(self.agent_directory(), account)
                .map_err(|_| Refusal::Setup)?;
            if config.ids.initiator != ids.initiator || config.ids.agent != ids.agent {
                return Err(Refusal::Principals);
            }
            let allowed = match remote {
                Remote::Pull => matches!(config.access, Access::Read | Access::ReadCreate),
                Remote::Push(_) => matches!(config.access, Access::Create | Access::ReadCreate),
            };
            if !allowed {
                return Err(Refusal::Denied);
            }
            let lookup = |error: io::Error| match error.kind() {
                io::ErrorKind::AlreadyExists if matches!(remote, Remote::Push(_)) => {
                    Refusal::Collision
                }
                io::ErrorKind::NotFound => Refusal::Missing,
                _ => Refusal::Io,
            };
            match remote {
                Remote::Pull => {
                    RootedSource::inspect(root.as_handle(), name).map_err(|error| match error {
                        SourceError::Io(error) => lookup(error),
                        SourceError::Unsupported => Refusal::UnsupportedSource,
                        SourceError::Changed => Refusal::SourceChanged,
                        SourceError::Plan(_) | SourceError::Send(_) => Refusal::Io,
                    })
                }
                Remote::Push(_) if !crate::windows_path::wire(name) => Err(Refusal::Io),
                Remote::Push(layout) => require_absent_beneath(root.as_handle(), name, account)
                    .map(|()| layout)
                    .map_err(lookup),
            }
        }

        pub fn configure(
            account: &Account,
            request: Option<Access>,
            confirm: impl FnOnce() -> io::Result<()>,
        ) -> Result<AgentConfiguration, ProfileError> {
            ProfilePath::open_verified(account)?
                .configure(account, request, confirm)
                .map_err(ProfileError::Setup)
        }

        fn inspect_directory(
            dir: BorrowedHandle<'_>,
            account: &Account,
        ) -> Result<(AgentConfiguration, File), AgentDirectoryError> {
            require_private_acl(dir, account)?;
            let root = child::open_profile_directory(dir, "root")
                .map_err(AgentDirectoryError::RootOpen)?;
            require_private_acl(root.as_handle(), account).map_err(AgentDirectoryError::RootAcl)?;
            let principals = open_private_child(dir, "principals", ChildKind::Source, account)?;
            let policy = open_private_child(dir, "access", ChildKind::Source, account)?;
            let config = AgentConfiguration {
                ids: PushPrincipals::read(&principals)?,
                access: Access::read(&policy)?,
            };
            Ok((config, root))
        }

        /// Includes the volume root and the profile.
        pub fn ancestor_count(&self) -> usize {
            self.path.ancestors.len() + 2
        }
    }

    /// Holds the initiator's private index directory and all ancestors without
    /// delete sharing. Opening it neither needs nor checks the agent directory.
    pub struct IndexChain {
        _path: ProfilePath,
        index: File,
    }

    #[must_use = "dropping the guard releases the job lock"]
    pub struct LockedJob<'a> {
        chain: &'a IndexChain,
        account: &'a Account,
        name: String,
        file: File,
    }

    /// The parent lock is released after inspection. Reopen and recheck
    /// under that lock before applying any recovery action.
    #[derive(Debug, PartialEq, Eq)]
    #[must_use]
    pub enum StartedPull {
        /// Neither the job journal nor the final name exists. This never authorizes resend.
        NoJournal,
        /// The current bound journal is still staging, its stage matches the
        /// saved identity, and the final name does not exist.
        Staging,
        /// Anything else, as recovery inspection reads it. An expired journal is `Unknown`.
        Publication(Action),
    }

    impl StartedPull {
        fn require_staging(self) -> Result<(), ResumePullError> {
            match self {
                Self::Staging => Ok(()),
                other => Err(ResumePullError::NotStaging(other)),
            }
        }
    }

    pub enum RecoveredPull<'j, 'r> {
        Resume(ResumePull<'j, 'r>),
        Completed {
            job: u128,
            digest: crate::manifest::Digest,
        },
    }

    #[derive(Debug)]
    pub enum RecoverPullError {
        Resume(ResumePullError),
        Finish(publication::Error),
    }

    /// A started pull with a fresh attempt for request 1.
    pub struct ResumePull<'j, 'r> {
        budget: RequestBudget,
        job: &'r PendingJob<'j>,
        destination: &'r job_format::WindowsPullDestination,
        alias: &'r str,
        principals: crate::push_binding::Principals<'r>,
        remote: &'r str,
        expected: Option<crate::manifest::Digest>,
        attempt: Attempt,
    }

    /// The job keeps the index lock. Errors before `Resume` change no file.
    #[derive(Debug)]
    pub enum ResumePullError {
        /// SSH setup or request 1 failed.
        Handshake(io::Error),
        /// The request, saved plan, parent lock or recovery inspection failed.
        Classify(readback::Error),
        Attempt(io::Error),
        /// The job cannot resume. This never authorizes resend.
        NotStaging(StartedPull),
        /// Manifest 2 was unreadable.
        Manifest(crate::manifest::wire::ReadError),
        /// Manifest 2 differs from the saved plan.
        SourceChanged,
        /// Reopening the stage failed. Classify again before retrying.
        Resume(crate::recovery::RecoveryError),
        /// The transfer stopped after the stage reopened. Classify again before retrying.
        Receive(ReceiveError),
        /// CONF 3, publication or DONE 3 failed, as the inner error says.
        Commit(publication::StdioError),
    }

    #[must_use = "dropping the pending job releases the index lock"]
    pub struct PendingJob<'a> {
        index: LockedJob<'a>,
        id: u128,
        state: JobState,
    }

    #[derive(Debug)]
    pub enum OpenPushError {
        Index(io::Error),
        HashConflict { started: bool },
        SavedPushMismatch,
    }

    #[derive(Debug)]
    pub enum OpenPullError {
        Index(io::Error),
        HashConflict { started: bool },
    }

    #[derive(Debug)]
    pub enum PlanPushError {
        Index(io::Error),
        Source(crate::sender::SourceError),
    }

    #[derive(Debug)]
    pub enum PrepareInspectError {
        Index(io::Error),
        MissingPrincipals,
        Source(crate::sender::SourceError),
        Destination(io::Error),
    }

    #[derive(Debug)]
    pub enum InspectError {
        InvalidInput,
        Profile(ProfileError),
        Prepare(PrepareInspectError),
        Ssh(io::Error),
        Refused(Refusal),
    }

    pub fn inspect_over_ssh(
        account: &Account,
        alias: &str,
        direction: Direction,
        path: &Path,
        name: &str,
    ) -> Result<Layout, InspectError> {
        inspect_with(
            || IndexChain::open(account),
            account,
            alias,
            direction,
            path,
            name,
            crate::ssh::inspect,
        )
    }

    fn inspect_with(
        open_index: impl FnOnce() -> Result<IndexChain, ProfileError>,
        account: &Account,
        alias: &str,
        direction: Direction,
        path: &Path,
        name: &str,
        inspect: impl FnOnce(
            &Account,
            &str,
            &PushPrincipals,
            Remote,
            &str,
        ) -> io::Result<Result<Layout, Refusal>>,
    ) -> Result<Layout, InspectError> {
        let limit = match direction {
            Direction::Push => MAX_PUSH_NAME,
            Direction::Pull => MAX_PULL_NAME,
        };
        if !crate::valid_alias(alias) || name.len() > limit || !crate::valid_name(name) {
            return Err(InspectError::InvalidInput);
        }
        let (ids, remote) = open_index()
            .map_err(InspectError::Profile)?
            .prepare_inspect(account, alias, direction, path)
            .map_err(InspectError::Prepare)?;
        inspect(account, alias, &ids, remote, name)
            .map_err(InspectError::Ssh)?
            .map_err(InspectError::Refused)
    }

    /// A fresh push planned under its job lock, with the attempt for request 1.
    #[must_use = "dropping the prepared push releases the index lock"]
    pub struct PreparedPush<'a, 'r> {
        job: PendingJob<'a>,
        file: RootedSource<'static>,
        attempt: Attempt,
        source: &'r job_format::WindowsPushSource,
        alias: &'r str,
        principals: crate::push_binding::Principals<'r>,
        remote: &'r str,
        expected: Option<crate::manifest::Digest>,
    }

    /// Either error releases the lock. Reopen the job before retrying.
    #[derive(Debug)]
    pub enum TransferPushError {
        /// SSH setup, request 1, SRCE, PRNT or the answer to manifest 2 failed.
        /// Nothing was saved or started.
        Handshake(io::Error),
        /// The receiver answered that its destination conflicts or lacks space.
        /// Nothing was saved or started.
        Refused(io::Error),
        /// The plan or the locked job failed before start 3 was sent.
        Index(io::Error),
    }

    impl From<io::Error> for TransferPushError {
        fn from(error: io::Error) -> Self {
            Self::Handshake(error)
        }
    }

    impl<'a> PreparedPush<'a, '_> {
        pub fn attempt(&self) -> Attempt {
            self.attempt
        }

        /// Start SSH with the account and alias of the locked request.
        /// Keep the returned job locked until the caller handles the push status.
        pub fn transfer_over_ssh(
            self,
        ) -> Result<(PendingJob<'a>, crate::ssh::PushStatus), TransferPushError> {
            let (child, greeting) = crate::ssh::connect(self.job.index.account, self.alias)?;
            self.transfer_over_child(child, greeting)
        }

        /// Transfer like [`Self::transfer_over_ssh`] over a child that the
        /// caller started. The child must answer the greeting by `greeting`.
        pub fn transfer_over_child(
            self,
            child: crate::windows_pipe::Child,
            greeting: std::time::Instant,
        ) -> Result<(PendingJob<'a>, crate::ssh::PushStatus), TransferPushError> {
            crate::ssh::push_exchange(
                child,
                greeting,
                self.expected,
                self.attempt,
                |mut input, mut output| self.transfer_over_stdio(&mut input, &mut output),
            )
        }

        /// Supply fresh SSH streams. Request 1 negotiates push before SRCE and
        /// PRNT. The receiver answers manifest 2, then the binding and start
        /// record are saved before start 3. The returned job holds the lock
        /// even if the transfer fails. Query it before retrying.
        pub fn transfer_over_stdio(
            self,
            input: &mut impl io::Read,
            output: &mut impl Write,
        ) -> Result<(PendingJob<'a>, Result<(), StdioError>), TransferPushError> {
            let manifest =
                crate::manifest::Manifest::parse(self.file.canonical(), self.expected.as_ref())
                    .map_err(|_| TransferPushError::Index(io::ErrorKind::InvalidInput.into()))?;
            let push = self
                .source
                .initiate_transfer(
                    self.attempt,
                    self.principals,
                    self.remote,
                    self.expected,
                    input,
                    output,
                )
                .map_err(TransferPushError::Handshake)?;
            let binding = push.binding(
                self.attempt.job,
                self.principals,
                self.remote,
                &manifest,
                self.expected,
            );
            self.job
                .push_over_stdio(&binding, self.attempt, self.file, input, output)
        }
    }

    impl From<io::Error> for ResumePullError {
        fn from(error: io::Error) -> Self {
            Self::Handshake(error)
        }
    }

    impl ResumePull<'_, '_> {
        /// Share the batch's eight outstanding request slots with other pulls in this process.
        pub fn with_request_budget(mut self, budget: RequestBudget) -> Self {
            self.budget = budget;
            self
        }

        /// Resume over SSH. The inner result reports shutdown after completion.
        pub fn transfer_over_ssh(self) -> Result<io::Result<()>, ResumePullError> {
            let ((), shutdown) = crate::ssh::transfer(
                self.job.index.account,
                self.alias,
                crate::control::progress::Transfer::Pull,
                self.attempt,
                |mut input, mut output| self.transfer_over_stdio(&mut input, &mut output),
            )?;
            Ok(shutdown)
        }

        fn transfer_over_stdio(
            self,
            input: &mut impl io::Read,
            output: &mut impl Write,
        ) -> Result<(), ResumePullError> {
            crate::control::initiate_pull(input, output, self.attempt, self.remote)?;
            self.receive_over_stdio(input, output)
        }

        pub fn attempt(&self) -> Attempt {
            self.attempt
        }

        pub fn saved_job_and_digest(
            &self,
        ) -> Result<(u128, crate::manifest::Digest), ResumePullError> {
            let plan = self
                .job
                .state()
                .plan()
                .and_then(|plan| plan.ok_or(io::ErrorKind::InvalidData.into()))
                .map_err(|error| ResumePullError::Classify(readback::Error::Io(error)))?;
            Ok((self.job.id, *plan.manifest.file_digest()))
        }

        /// Supply the streams after request 1. Under a fresh parent lock, accept
        /// only revalidated staging and a manifest 2 equal to the saved plan
        /// before reopening the stage, then receive and commit with completion 3.
        pub fn receive_over_stdio(
            self,
            input: &mut impl io::Read,
            output: &mut impl Write,
        ) -> Result<(), ResumePullError> {
            let attempt = self.attempt;
            self.job
                .with_started_pull(
                    self.destination,
                    self.alias,
                    self.principals,
                    self.remote,
                    self.expected,
                    |held, request, manifest| {
                        held.classify_pull(request)
                            .map_err(ResumePullError::Classify)?
                            .require_staging()?;
                        let canonical = crate::manifest::wire::read(input, attempt, 2, None)
                            .map_err(ResumePullError::Manifest)?;
                        if canonical != manifest.canonical() {
                            return Err(ResumePullError::SourceChanged);
                        }
                        held.resume_with_request_budget(request, attempt.nonce, self.budget)
                            .map_err(ResumePullError::Resume)?
                            .receive_all(manifest, &mut *input, &mut *output)
                            .map_err(ResumePullError::Receive)?
                            .commit_over_stdio(
                                manifest,
                                request.expected.as_ref(),
                                3,
                                input,
                                output,
                            )
                            .map_err(ResumePullError::Commit)
                    },
                )
                .map_err(|error| ResumePullError::Classify(readback::Error::Io(error)))?
        }
    }

    impl<'j> PendingJob<'j> {
        fn read(mut index: LockedJob<'j>, id: u128) -> io::Result<Self> {
            let state = JobState::read(&mut index.io()?, id)?;
            index.recheck()?;
            Ok(Self { index, id, state })
        }

        fn push_retry(
            &self,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<job_format::Retry, OpenPushError> {
            self.state.retry(expected).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    OpenPushError::HashConflict {
                        started: matches!(self.state, JobState::Started(_)),
                    }
                } else {
                    OpenPushError::Index(error)
                }
            })
        }

        fn pull_retry(
            &self,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<job_format::Retry, OpenPullError> {
            self.state.retry(expected).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    OpenPullError::HashConflict {
                        started: matches!(self.state, JobState::Started(_)),
                    }
                } else {
                    OpenPullError::Index(error)
                }
            })
        }

        pub fn job(&self) -> u128 {
            self.id
        }

        pub fn new_attempt(&self) -> io::Result<Attempt> {
            Ok(Attempt {
                job: self.id,
                nonce: u128::from_be_bytes(random_bytes()?),
            })
        }

        pub fn state(&self) -> &JobState {
            &self.state
        }

        pub fn started_push<'a>(
            &'a self,
            source: &'a job_format::WindowsPushSource,
            alias: &'a str,
            principals: crate::push_binding::Principals<'_>,
            remote: &'a str,
            expected: Option<crate::manifest::Digest>,
        ) -> io::Result<crate::sender::StartedPush<'a>> {
            let JobState::Started(bytes) = &self.state else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            if self.index.name != job_name(&source.request(alias, remote)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let plan = crate::recovery::journal::header::decode(bytes)?;
            principals.check_saved_push(self.id, &source.source_id(), remote, expected, &plan)?;
            self.index.recheck()?;
            Ok(crate::sender::StartedPush {
                attempt: self.new_attempt()?,
                plan,
                remote,
                source,
                account: self.index.account,
                alias,
            })
        }

        /// Query a started pull under the held index lock. The destination
        /// parent lock lasts only for this call and is released on return,
        /// so reopen and recheck the files before applying the action.
        /// Contention on that lock is `WouldBlock`. This creates nothing.
        pub fn query_started_pull(
            &self,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            principals: crate::push_binding::Principals<'_>,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<Action, readback::Error> {
            self.with_started_pull(
                destination,
                alias,
                principals,
                remote,
                expected,
                |held, request, _| held.query_publication(request),
            )
            .map_err(readback::Error::Io)?
        }

        /// Finish a started pull under the held index lock, as `finish_pull`
        /// does under the destination parent lock taken for this call.
        /// Contention on that lock is `Unknown(WouldBlock)`, and a saved plan
        /// that differs from the request is `Unknown(AlreadyExists)`.
        pub fn finish_started_pull(
            &self,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            principals: crate::push_binding::Principals<'_>,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<Action, publication::Error> {
            self.finish_started_pull_with_digest(destination, alias, principals, remote, expected)
                .map(|(action, _)| action)
        }

        fn finish_started_pull_with_digest(
            &self,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            principals: crate::push_binding::Principals<'_>,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<(Action, crate::manifest::Digest), publication::Error> {
            self.with_started_pull(
                destination,
                alias,
                principals,
                remote,
                expected,
                |held, request, manifest| {
                    held.finish_pull(request)
                        .map(|action| (action, *manifest.file_digest()))
                },
            )
            .map_err(publication::Error::Unknown)?
        }

        /// Resume only a matching stage. Recheck publication under the parent lock
        /// before reporting the saved digest. A missing journal never permits resend.
        pub fn recover_started_pull<'r>(
            &'r self,
            destination: &'r job_format::WindowsPullDestination,
            alias: &'r str,
            principals: crate::push_binding::Principals<'r>,
            remote: &'r str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<RecoveredPull<'j, 'r>, RecoverPullError> {
            use ResumePullError::NotStaging;
            use StartedPull::Publication;

            match self.resume_started_pull(destination, alias, principals, remote, expected) {
                Ok(resume) => return Ok(RecoveredPull::Resume(resume)),
                Err(NotStaging(Publication(Action::Completed | Action::FinishSync))) => {}
                Err(error) => return Err(RecoverPullError::Resume(error)),
            }
            let (action, digest) = self
                .finish_started_pull_with_digest(destination, alias, principals, remote, expected)
                .map_err(RecoverPullError::Finish)?;
            match action {
                Action::Completed => Ok(RecoveredPull::Completed {
                    job: self.id,
                    digest,
                }),
                other => Err(RecoverPullError::Resume(NotStaging(Publication(other)))),
            }
        }

        /// Classify a started pull for retry under the held index lock and a
        /// destination parent lock taken for this call, with the same request
        /// checks as `query_started_pull`. The job retains the index lock.
        pub fn classify_started_pull(
            &self,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            principals: crate::push_binding::Principals<'_>,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<StartedPull, readback::Error> {
            self.with_started_pull(
                destination,
                alias,
                principals,
                remote,
                expected,
                |held, request, _| held.classify_pull(request),
            )
            .map_err(readback::Error::Io)?
        }

        /// Draw a fresh attempt only for a matching staging job. Release the
        /// parent lock before connecting and recheck staging on receipt.
        pub fn resume_started_pull<'r>(
            &'r self,
            destination: &'r job_format::WindowsPullDestination,
            alias: &'r str,
            principals: crate::push_binding::Principals<'r>,
            remote: &'r str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<ResumePull<'j, 'r>, ResumePullError> {
            self.classify_started_pull(destination, alias, principals, remote, expected)
                .map_err(ResumePullError::Classify)?
                .require_staging()?;
            Ok(ResumePull {
                budget: RequestBudget::default(),
                job: self,
                destination,
                alias,
                principals,
                remote,
                expected,
                attempt: self.new_attempt().map_err(ResumePullError::Attempt)?,
            })
        }

        fn with_started_pull<T>(
            &self,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            principals: crate::push_binding::Principals<'_>,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
            f: impl FnOnce(&LockedReceiverParent<'_>, &Binding<'_>, &Manifest<'_>) -> T,
        ) -> io::Result<T> {
            let JobState::Started(bytes) = &self.state else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            if self.index.name != job_name(&destination.request(alias, remote)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let plan = crate::recovery::journal::header::decode(bytes)?;
            let chain = PullDestinationChain::open(destination)?;
            let held = chain.lock(self.index.account)?;
            let request = Binding {
                job: self.id,
                initiator: principals.initiator,
                agent: principals.agent,
                direction: Direction::Pull,
                source: remote.as_bytes(),
                parent: held.parent_id(),
                final_name: chain.leaf(),
                manifest_id: plan.manifest.id(),
                expected,
                no_replace: true,
            };
            if plan.binding != request {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            self.index.recheck()?;
            Ok(f(&held, &request, &plan.manifest))
        }

        /// Supply the authenticated binding. Saving a plan does not authorize a start.
        pub fn save_plan(mut self, binding: &Binding, canonical: &[u8]) -> io::Result<Self> {
            self.save_plan_locked(binding, canonical)?;
            Ok(self)
        }

        fn save_plan_locked(&mut self, binding: &Binding, canonical: &[u8]) -> io::Result<()> {
            self.state
                .save_plan(self.id, binding, canonical, |bytes| match bytes {
                    Some(bytes) => self.index.append(bytes),
                    None => self.index.recheck(),
                })
        }

        /// Keep the returned lock through transfer. Query a started job before retrying.
        pub fn record_start(mut self) -> io::Result<Self> {
            self.record_start_locked()?;
            Ok(self)
        }

        fn record_start_locked(&mut self) -> io::Result<()> {
            self.state.record_start(|marker| self.index.append(marker))
        }

        pub fn plan_push(
            &self,
            source: &job_format::WindowsPushSource,
            alias: &str,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<RootedSource<'static>, PlanPushError> {
            if self.index.name != job_name(&source.request(alias, remote)) {
                return Err(PlanPushError::Index(io::ErrorKind::InvalidInput.into()));
            }
            if self.state.retry(expected).map_err(PlanPushError::Index)?
                != job_format::Retry::Transfer
            {
                return Err(PlanPushError::Index(io::ErrorKind::AlreadyExists.into()));
            }
            self.index.recheck().map_err(PlanPushError::Index)?;
            source
                .plan(expected.as_ref())
                .map_err(PlanPushError::Source)
        }

        /// Plan a fresh push and draw its attempt before connecting. Supply a
        /// validated alias and remote path and the authenticated principals.
        pub fn prepare_push<'r>(
            self,
            source: &'r job_format::WindowsPushSource,
            alias: &'r str,
            principals: crate::push_binding::Principals<'r>,
            remote: &'r str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<PreparedPush<'j, 'r>, PlanPushError> {
            let file = self.plan_push(source, alias, remote, expected)?;
            let attempt = self.new_attempt().map_err(PlanPushError::Index)?;
            Ok(PreparedPush {
                job: self,
                file,
                attempt,
                source,
                alias,
                principals,
                remote,
                expected,
            })
        }

        /// Supply the authenticated binding and attempt from request 1.
        /// The receiver keeps its destination locked from its answer to
        /// manifest 2 while the start record is synced.
        /// The returned job holds the lock even if the transfer fails.
        pub fn push_over_stdio(
            self,
            binding: &Binding<'_>,
            attempt: Attempt,
            source: RootedSource<'_>,
            input: &mut impl io::Read,
            output: &mut impl Write,
        ) -> Result<(Self, Result<(), StdioError>), TransferPushError> {
            use TransferPushError::{Handshake, Index, Refused};

            if binding.direction != Direction::Push || attempt.job != self.id {
                return Err(Index(io::ErrorKind::InvalidInput.into()));
            }
            if matches!(self.state, JobState::Started(_)) {
                return Err(Index(io::ErrorKind::AlreadyExists.into()));
            }
            // Report a changed source even if the receiver would refuse the file too.
            self.state
                .check_plan(self.id, binding, source.canonical())
                .map_err(Index)?;
            // A refusal after the start record would leave no journal to resolve
            // the job with, so save nothing before the receiver holds the file.
            let held = source
                .offer_push(attempt, input, output)
                .map_err(|error| match error {
                    OfferError::Exchange(error) => Handshake(error),
                    OfferError::Refused(error) => Refused(error),
                })?;
            let pending = self
                .save_plan(binding, held.canonical())
                .and_then(Self::record_start)
                .map_err(Index)?;
            let transfer = held.serve_over_stdio(input, output);
            Ok((pending, transfer))
        }
    }

    impl LockedJob<'_> {
        fn recheck(&self) -> io::Result<()> {
            let directory = self.chain.index_directory();
            require_private_acl(directory, self.account)?;
            recheck_final(directory, &self.name, &self.file, self.account)
        }

        pub fn io(&mut self) -> io::Result<impl io::Read + io::Write + io::Seek + '_> {
            self.recheck()?;
            Ok(&mut self.file)
        }

        fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.io()?.write_all(bytes)?;
            self.sync_all()
        }

        pub fn sync_all(&self) -> io::Result<()> {
            self.recheck()?;
            self.file.sync_all()?;
            self.recheck()
        }
    }

    impl Drop for LockedJob<'_> {
        fn drop(&mut self) {
            let _ = self.file.unlock();
        }
    }

    fn job_name(request: &[u8]) -> String {
        format!("job-{}", blake3::hash(request))
    }

    fn principals_name(alias: &str) -> String {
        format!("principals-{}", blake3::hash(alias.as_bytes()))
    }

    impl IndexChain {
        /// Lock an existing job without waiting. Supply the canonical request
        /// bytes without the attempt nonce. Only a missing job returns None.
        /// Lock contention and sharing violations return `WouldBlock`.
        pub fn lock_job<'a>(
            &'a self,
            account: &'a Account,
            request: &[u8],
        ) -> io::Result<Option<LockedJob<'a>>> {
            const ERROR_SHARING_VIOLATION: i32 = 32;
            if request.is_empty() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let directory = self.index_directory();
            require_private_acl(directory, account)?;
            let name = job_name(request);
            let file = match child::open_job(directory, &name, account) {
                Ok(Some(file)) => file,
                Ok(None) => return Ok(None),
                Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Err(error) => return Err(error),
            };
            file.try_lock()?;
            let guard = LockedJob {
                chain: self,
                account,
                name,
                file,
            };
            guard.recheck()?;
            Ok(Some(guard))
        }

        fn existing_job<'a>(
            &'a self,
            account: &'a Account,
            request: &[u8],
        ) -> io::Result<Option<(LockedJob<'a>, u128)>> {
            let Some(mut job) = self.lock_job(account, request)? else {
                return Ok(None);
            };
            let id = job_format::read_id(&mut job.io()?, request)?;
            job.sync_all()?;
            Ok(Some((job, u128::from_be_bytes(id))))
        }

        /// Lock the job for `request`, or create it with a fresh random ID,
        /// and return the synced ID with the cursor after the request record.
        /// A record for another request is `InvalidData`. A concurrent
        /// holder or creator is `WouldBlock`. Neither replaces the job.
        /// A failed install can leave a private stage in the index directory.
        pub fn open_or_create_job<'a>(
            &'a self,
            account: &'a Account,
            request: &[u8],
        ) -> io::Result<(LockedJob<'a>, u128)> {
            if let Some(existing) = self.existing_job(account, request)? {
                return Ok(existing);
            }
            let directory = self.index_directory();
            let id = random_bytes()?;
            let stage = StageFile::create(directory, u128::from_be_bytes(id), account)?;
            stage.file().try_lock()?;
            let verify = || {
                require_private_acl(directory, account)?;
                stage.recheck(account)
            };
            verify()?;
            stage.file().write_all(&job_format::record(id, request))?;
            verify()?;
            stage.file().sync_all()?;
            verify()?;
            let name = job_name(request);
            let file = stage.rename_noreplace(&name).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    io::ErrorKind::WouldBlock.into()
                } else {
                    error
                }
            })?;
            let job = LockedJob {
                chain: self,
                account,
                name,
                file,
            };
            job.sync_all()?;
            Ok((job, u128::from_be_bytes(id)))
        }

        /// Open or create a locked job and recover its saved state.
        /// A malformed plan or start record returns `InvalidData` and releases
        /// the lock without replacing the job. Compare the saved binding with
        /// the authenticated request before using the plan.
        pub fn open_pending_job<'a>(
            &'a self,
            account: &'a Account,
            request: &[u8],
        ) -> io::Result<PendingJob<'a>> {
            let (job, id) = self.open_or_create_job(account, request)?;
            PendingJob::read(job, id)
        }

        /// Lock the job for this push and route its retry before connecting.
        /// Supply a validated alias and remote path and the authenticated principals.
        /// Neither route opens the source.
        /// Keep the job locked through transfer or query and check PRNT on query.
        pub fn open_push<'a>(
            &'a self,
            account: &'a Account,
            source: &job_format::WindowsPushSource,
            alias: &str,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
            principals: crate::push_binding::Principals<'_>,
        ) -> Result<(PendingJob<'a>, job_format::Retry), OpenPushError> {
            let job = self
                .open_pending_job(account, &source.request(alias, remote))
                .map_err(OpenPushError::Index)?;
            let retry = job.push_retry(expected)?;
            if retry == job_format::Retry::Query {
                let plan = job
                    .state
                    .plan()
                    .and_then(|plan| plan.ok_or(io::ErrorKind::InvalidData.into()))
                    .map_err(OpenPushError::Index)?;
                principals
                    .check_saved_push(job.id, &source.source_id(), remote, expected, &plan)
                    .map_err(|_| OpenPushError::SavedPushMismatch)?;
            }
            Ok((job, retry))
        }

        /// Inspect an existing job for diagnostics only. Before retrying, call
        /// `open_push` with authenticated principals to lock and verify the job.
        pub fn existing_push_retry(
            &self,
            account: &Account,
            source: &job_format::WindowsPushSource,
            alias: &str,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<Option<job_format::Retry>, OpenPushError> {
            let Some((job, id)) = self
                .existing_job(account, &source.request(alias, remote))
                .map_err(OpenPushError::Index)?
            else {
                return Ok(None);
            };
            PendingJob::read(job, id)
                .map_err(OpenPushError::Index)?
                .push_retry(expected)
                .map(Some)
        }

        /// Lock a pull for a validated alias and remote path without opening the destination.
        /// On Query, check the saved binding against the authenticated request and
        /// reconcile the local destination before contacting the sender.
        pub fn open_pull<'a>(
            &'a self,
            account: &'a Account,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<(PendingJob<'a>, job_format::Retry), OpenPullError> {
            let job = self
                .open_pending_job(account, &destination.request(alias, remote))
                .map_err(OpenPullError::Index)?;
            let retry = job.pull_retry(expected)?;
            Ok((job, retry))
        }

        pub fn existing_pull_retry(
            &self,
            account: &Account,
            destination: &job_format::WindowsPullDestination,
            alias: &str,
            remote: &str,
            expected: Option<crate::manifest::Digest>,
        ) -> Result<Option<job_format::Retry>, OpenPullError> {
            let Some((job, id)) = self
                .existing_job(account, &destination.request(alias, remote))
                .map_err(OpenPullError::Index)?
            else {
                return Ok(None);
            };
            PendingJob::read(job, id)
                .map_err(OpenPullError::Index)?
                .pull_retry(expected)
                .map(Some)
        }

        /// Check every ancestor before looking for an existing index directory.
        pub fn open(account: &Account) -> Result<Self, ProfileError> {
            ProfilePath::open_verified(account)?.open_index(account)
        }

        pub fn import(
            account: &Account,
            alias: &str,
            ids: &PushPrincipals,
            confirm: impl FnOnce() -> io::Result<()>,
        ) -> Result<(), ProfileError> {
            ProfilePath::open_verified(account)?
                .import(account, alias, ids, confirm)
                .map_err(ProfileError::Setup)
        }

        pub fn index_directory(&self) -> BorrowedHandle<'_> {
            self.index.as_handle()
        }

        /// Read the private pair imported for exactly `alias` after rechecking
        /// the index ACL. Only a missing pair is `None`.
        pub fn push_principals(
            &self,
            account: &Account,
            alias: &str,
        ) -> io::Result<Option<PushPrincipals>> {
            require_private_acl(self.index.as_handle(), account)?;
            let name = principals_name(alias);
            child::try_open_private_file(self.index.as_handle(), &name, account)?
                .map(PushPrincipals::read)
                .transpose()
        }

        /// Read the pair for exactly `alias`, then check the local push source
        /// or pull destination. Neither step creates a job or receiver record.
        /// Check both again before transferring.
        pub fn prepare_inspect(
            &self,
            account: &Account,
            alias: &str,
            direction: Direction,
            path: &Path,
        ) -> Result<(PushPrincipals, Remote), PrepareInspectError> {
            let ids = self
                .push_principals(account, alias)
                .map_err(PrepareInspectError::Index)?
                .ok_or(PrepareInspectError::MissingPrincipals)?;
            let remote = match direction {
                Direction::Push => Remote::Push(
                    RootedSource::inspect_local(path).map_err(PrepareInspectError::Source)?,
                ),
                Direction::Pull => {
                    inspect_local_destination(path, account)
                        .map_err(PrepareInspectError::Destination)?;
                    Remote::Pull
                }
            };
            Ok((ids, remote))
        }
    }

    impl ProfilePath {
        fn open_verified(account: &Account) -> Result<Self, ProfileError> {
            let path = Self::open_path(account.profile())?;
            for (depth, ancestor) in path.ancestors().enumerate() {
                require_ancestor_acl(ancestor, account).map_err(|error| {
                    let location = match depth {
                        0 => ProfileLocation::Root,
                        _ => ProfileLocation::Ancestor(depth),
                    };
                    ProfileError::Acl(location, error)
                })?;
            }
            require_ancestor_acl(path.profile(), account)
                .map_err(|error| ProfileError::Acl(ProfileLocation::Profile, error))?;
            Ok(path)
        }

        fn import(
            &self,
            account: &Account,
            alias: &str,
            ids: &PushPrincipals,
            confirm: impl FnOnce() -> io::Result<()>,
        ) -> io::Result<()> {
            let pair = [ids.initiator, ids.agent].concat();
            PushPrincipals::decode(&pair)?;
            let name = principals_name(alias);
            let temp = format!("{name}.setup");
            let index = child::open_index_directory(self.profile())?;
            if let Some(dir) = &index {
                let dir = dir.as_handle();
                require_private_acl(dir, account)?;
                child::require_absent(dir, &temp).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("inspect {temp} before retrying import: {error}"),
                    )
                })?;
                if let Some(file) = child::try_open_private_file(dir, &name, account)? {
                    let old = PushPrincipals::read(file)?;
                    if old.initiator != ids.initiator || old.agent != ids.agent {
                        return Err(io::Error::other(
                            "different principals for this alias, refusing to replace",
                        ));
                    }
                    return Ok(());
                }
            }
            confirm()?;
            let index = match index {
                Some(dir) => dir,
                None => child::create_index_directory(self.profile(), account)?,
            };
            let dir = index.as_handle();
            require_private_acl(dir, account)?;
            let mut file = child::create_import(dir, &temp, account)?;
            file.write_all(&pair)?;
            file.sync_all()?;
            child::rename_noreplace(dir, &file, &name)
        }

        fn configure(
            &self,
            account: &Account,
            request: Option<Access>,
            confirm: impl FnOnce() -> io::Result<()>,
        ) -> io::Result<AgentConfiguration> {
            let profile = self.profile();
            child::require_absent(profile, child::SETUP).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("inspect {} before retrying setup: {error}", child::SETUP),
                )
            })?;
            if let Some(dir) = child::open_agent_directory(profile)? {
                let (config, _) = ProfileChain::inspect_directory(dir.as_handle(), account)?;
                if request.is_some_and(|access| access != config.access) {
                    return Err(io::Error::other("access differs, refusing to replace"));
                }
                return Ok(config);
            }
            let access = request.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "no configuration, run xfer setup --access with the desired mode",
                )
            })?;
            confirm()?;
            let ids = generate_push_principals()?;
            let dir = child::create_setup(profile, account)?;
            let mut principals = create_private_file(dir.as_handle(), "principals", account)?;
            principals.write_all(&ids.initiator)?;
            principals.write_all(&ids.agent)?;
            principals.sync_all()?;
            drop(principals);
            let mut policy = create_private_file(dir.as_handle(), "access", account)?;
            writeln!(policy, "{}", access.label())?;
            policy.sync_all()?;
            drop(policy);
            let (config, _) = ProfileChain::inspect_directory(dir.as_handle(), account)?;
            if config.access != access
                || config.ids.initiator != ids.initiator
                || config.ids.agent != ids.agent
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            child::rename_noreplace(profile, &dir, ".xfer-agent")?;
            Ok(config)
        }

        fn open_agent(self, account: &Account) -> Result<ProfileChain, ProfileError> {
            let agent = child::open_agent_directory(self.profile())
                .map_err(|error| ProfileError::Open(ProfileLocation::AgentDirectory, error))?
                .ok_or(ProfileError::MissingAgentDirectory)?;
            require_private_acl(agent.as_handle(), account)
                .map_err(|error| ProfileError::Acl(ProfileLocation::AgentDirectory, error))?;
            Ok(ProfileChain { path: self, agent })
        }

        fn open_index(self, account: &Account) -> Result<IndexChain, ProfileError> {
            let index = child::open_index_directory(self.profile())
                .map_err(|error| ProfileError::Open(ProfileLocation::IndexDirectory, error))?
                .ok_or(ProfileError::MissingIndexDirectory)?;
            require_private_acl(index.as_handle(), account)
                .map_err(|error| ProfileError::Acl(ProfileLocation::IndexDirectory, error))?;
            Ok(IndexChain { _path: self, index })
        }

        fn open_path(path: &Path) -> Result<Self, ProfileError> {
            let invalid = || ProfileError::Path(io::ErrorKind::InvalidInput.into());
            let raw = path.to_str().ok_or_else(invalid)?;
            let [drive, b':', b'\\' | b'/', ..] = raw.as_bytes() else {
                return Err(invalid());
            };
            let root = VolumeRoot::open_with_access(*drive, child::READ_CONTROL)
                .map_err(|error| ProfileError::Open(ProfileLocation::Root, error))?;
            let mut ancestors = Vec::<File>::new();
            let mut names = raw[3..].split(['\\', '/']).peekable();
            while let Some(name) = names.next() {
                let parent = ancestors
                    .last()
                    .map_or(root.as_handle(), AsHandle::as_handle);
                let directory = child::open_profile_directory(parent, name).map_err(|error| {
                    let location = if names.peek().is_none() {
                        ProfileLocation::Profile
                    } else {
                        ProfileLocation::Ancestor(ancestors.len() + 1)
                    };
                    ProfileError::Open(location, error)
                })?;
                ancestors.push(directory);
            }
            let profile = ancestors.pop().ok_or_else(invalid)?;
            Ok(Self {
                root,
                ancestors,
                profile,
            })
        }

        /// Includes the volume root and excludes the profile itself.
        fn ancestors(&self) -> impl Iterator<Item = BorrowedHandle<'_>> {
            std::iter::once(self.root.as_handle())
                .chain(self.ancestors.iter().map(AsHandle::as_handle))
        }

        fn profile(&self) -> BorrowedHandle<'_> {
            self.profile.as_handle()
        }
    }

    /// The root directory of a local NTFS volume, opened by volume GUID and
    /// held without delete sharing.
    #[derive(Debug)]
    pub struct VolumeRoot(File);

    impl VolumeRoot {
        /// Open the volume mounted directly at `drive`, an ASCII letter.
        /// Refuse substituted, remote, non-disk and non-NTFS volumes.
        /// Require a case-insensitive root directory.
        pub fn open(drive: u8) -> io::Result<Self> {
            Self::open_with_access(drive, 0)
        }

        fn open_with_access(drive: u8, extra_access: u32) -> io::Result<Self> {
            let letter = drive_letter(drive).ok_or(io::ErrorKind::InvalidInput)?;
            let mount = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
            let mut guid = [0; 50];
            // SAFETY: mount is NUL-terminated and len is guid's capacity.
            let found = unsafe {
                GetVolumeNameForVolumeMountPointW(
                    mount.as_ptr(),
                    guid.as_mut_ptr(),
                    guid.len() as u32,
                )
            };
            if found == 0 {
                return Err(io::Error::last_os_error());
            }
            let guid = until_nul(&guid).ok_or(io::ErrorKind::InvalidData)?;
            let name = volume_name(guid).ok_or(io::ErrorKind::InvalidData)?;
            if !same_device(&dos_targets(&mount[..2])?, &dos_targets(name)?) {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let root = OpenOptions::new()
                .access_mode(
                    FILE_LIST_DIRECTORY
                        | FILE_TRAVERSE
                        | FILE_READ_ATTRIBUTES
                        | SYNCHRONIZE
                        | extra_access,
                )
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(OsString::from_wide(guid))?;
            let meta = root.metadata()?;
            let (device_type, characteristics) = device_information(&root)?;
            if !meta.is_dir()
                || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || !local_disk(device_type, characteristics)
                || !ntfs_volume(&root)?
            {
                return Err(io::ErrorKind::Unsupported.into());
            }
            child::require_case_insensitive(root.as_handle())?;
            Ok(Self(root))
        }

        /// Require the caller's available allocation units on this volume to
        /// cover `layout` plus `metadata_bytes`. Later writes can still fail
        /// with disk-full or quota errors.
        pub fn check_space(&self, layout: Layout, metadata_bytes: u64) -> io::Result<()> {
            full_size_information(&self.0)?.require_space(layout, metadata_bytes)
        }
    }

    impl AsHandle for VolumeRoot {
        fn as_handle(&self) -> BorrowedHandle<'_> {
            self.0.as_handle()
        }
    }

    fn dos_targets(device: &[u16]) -> io::Result<Vec<u16>> {
        let device: Vec<u16> = device.iter().copied().chain([0]).collect();
        let mut targets = vec![0; DOS_TARGETS_CAPACITY];
        // SAFETY: device is NUL-terminated and len is targets' capacity.
        let len =
            unsafe { QueryDosDeviceW(device.as_ptr(), targets.as_mut_ptr(), targets.len() as u32) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        targets.truncate(len as usize);
        Ok(targets)
    }

    fn device_information(root: &File) -> io::Result<(u32, u32)> {
        let mut status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut info = FsDeviceInformation {
            device_type: 0,
            characteristics: 0,
        };
        let len = size_of::<FsDeviceInformation>();
        // SAFETY: root stays open, and status and info are live writable
        // buffers of their declared sizes for this synchronous call.
        let code = unsafe {
            NtQueryVolumeInformationFile(
                root.as_raw_handle(),
                &mut status,
                (&raw mut info).cast(),
                len as u32,
                FILE_FS_DEVICE_INFORMATION,
            )
        };
        if code != 0 {
            // SAFETY: RtlNtStatusToDosError only reads its integer argument.
            let error = unsafe { RtlNtStatusToDosError(code) };
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        if status.information != len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((info.device_type, info.characteristics))
    }

    fn full_size_information(root: &File) -> io::Result<FullSizeInformation> {
        let mut status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut info = FullSizeInformation::default();
        let len = size_of::<FullSizeInformation>();
        // SAFETY: root stays open, and status and info are live writable
        // buffers of their declared sizes for this synchronous call.
        let code = unsafe {
            NtQueryVolumeInformationFile(
                root.as_raw_handle(),
                &mut status,
                (&raw mut info).cast(),
                len as u32,
                FILE_FS_FULL_SIZE_INFORMATION,
            )
        };
        if code != 0 {
            // SAFETY: RtlNtStatusToDosError only reads its integer argument.
            let error = unsafe { RtlNtStatusToDosError(code) };
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        if status.information != len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(info)
    }

    fn ntfs_volume(root: &File) -> io::Result<bool> {
        let mut name = [0; MAX_PATH + 1];
        // SAFETY: root stays open, the unused outputs are null and len is
        // name's capacity.
        let found = unsafe {
            GetVolumeInformationByHandleW(
                root.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if found == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(until_nul(&name).is_some_and(ntfs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn accept_only_ascii_letters() {
        for drive in 0..=u8::MAX {
            let expected = match drive {
                b'A'..=b'Z' => Some(drive),
                b'a'..=b'z' => Some(drive - b'a' + b'A'),
                _ => None,
            };
            assert_eq!(drive_letter(drive), expected, "{drive:#x}");
        }
    }

    #[test]
    fn accept_only_canonical_volume_guid_paths() {
        let path = wide(r"\\?\Volume{4c1b02c1-d990-11dc-99AE-806e6f6e6963}\");
        assert_eq!(
            volume_name(&path),
            Some(&wide("Volume{4c1b02c1-d990-11dc-99AE-806e6f6e6963}")[..])
        );
        for bad in [
            "",
            r"\\?\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}",
            r"\\.\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\",
            r"\??\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\",
            r"Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\",
            r"\\?\volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\",
            r"\\?\Volume{4c1b02c1d990-11dc-99ae-806e6f6e6963-}\",
            r"\\?\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e696}\",
            r"\\?\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e69633}\",
            r"\\?\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e696g}\",
            r"\\?\Volume4c1b02c1-d990-11dc-99ae-806e6f6e6963\",
            r"\\?\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\x\",
            r"\\?\C:\",
            "\\\\?\\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\\\0",
        ] {
            assert_eq!(volume_name(&wide(bad)), None, "{bad:?}");
        }
        assert_eq!(volume_name(&[0xd800]), None);
    }

    #[test]
    fn compare_first_dos_device_targets() {
        let volume = wide("\\Device\\HarddiskVolume3\0\0");
        assert!(same_device(&volume, &volume));
        assert!(same_device(
            &wide("\\Device\\HarddiskVolume3\0\\??\\D:\\stacked\0\0"),
            &volume
        ));
        for drive in [
            "\\??\\C:\\subst\0\0",
            "\\??\\C:\\subst\0\\Device\\HarddiskVolume3\0\0",
            "\\Device\\HarddiskVolume30\0\0",
            "\\device\\harddiskvolume3\0\0",
            "\\Device\\LanmanRedirector\\;Z:0\\server\\share\0\0",
            "\0\\Device\\HarddiskVolume3\0\0",
            "\\Device\\HarddiskVolume3",
            "",
        ] {
            assert!(!same_device(&wide(drive), &volume), "{drive:?}");
        }
        assert!(!same_device(&wide("\0\0"), &wide("\0\0")));
        assert!(!same_device(&wide("x"), &wide("x")));
    }

    #[test]
    fn accept_only_local_disks() {
        const REMOVABLE: u32 = 0x1;
        const REMOTE: u32 = 0x10;
        assert!(local_disk(0x7, 0));
        assert!(local_disk(0x7, REMOVABLE));
        for (device_type, characteristics) in [
            (0x7, REMOTE),
            (0x7, REMOTE | REMOVABLE),
            (0x8, 0),
            (0x14, 0),
            (0x14, REMOTE),
            (0x2, 0),
            (0x3, 0),
            (0x24, 0),
            (0, 0),
        ] {
            assert!(
                !local_disk(device_type, characteristics),
                "{device_type:#x} {characteristics:#x}"
            );
        }
    }

    #[test]
    fn encode_file_identity_as_big_endian_serial_and_reference() {
        let serial = 0x0123_4567_89ab_cdef;
        let file_id = [0x34, 0x12, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let reference = 0x0001_0000_0000_1234;
        assert_eq!(
            file_identity(serial, file_id, reference),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x12, 0x34
            ])
        );
        for byte in 8..16 {
            let mut wide_id = file_id;
            wide_id[byte] = 1;
            assert_eq!(file_identity(serial, wide_id, reference), None, "{byte}");
        }
        for internal in [0, reference + 1, reference.swap_bytes()] {
            assert_eq!(
                file_identity(serial, file_id, internal),
                None,
                "{internal:#x}"
            );
        }
    }

    #[test]
    fn accept_only_ntfs() {
        assert!(ntfs(&wide("NTFS")));
        for name in [
            "", "ntfs", "NTFS ", "NTFS\0", "FAT32", "exFAT", "ReFS", "CSVFS",
        ] {
            assert!(!ntfs(&wide(name)), "{name:?}");
        }
    }

    #[cfg(windows)]
    mod native {
        use super::super::VolumeRoot;
        use crate::layout::{Layout, MAX_SIZE};
        use std::{
            fs::{File, OpenOptions},
            io::{self, Write},
            os::windows::{fs::OpenOptionsExt, io::AsHandle},
            path::Path,
            process::Command,
        };

        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const ERROR_SHARING_VIOLATION: i32 = 32;

        fn system_drive() -> u8 {
            let drive = std::env::var("SystemDrive").unwrap();
            assert_eq!(drive.len(), 2, "{drive:?}");
            assert_eq!(drive.as_bytes()[1], b':', "{drive:?}");
            drive.as_bytes()[0]
        }

        fn unused_drive() -> Option<u8> {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetLogicalDrives() -> u32;
            }
            // SAFETY: GetLogicalDrives takes no arguments or pointers.
            let assigned = unsafe { GetLogicalDrives() };
            assert_ne!(assigned, 0, "{}", io::Error::last_os_error());
            (b'D'..=b'Z')
                .rev()
                .find(|&letter| assigned & (1 << (letter - b'A')) == 0)
        }

        fn open_for_delete(root: &Path) -> io::Result<File> {
            OpenOptions::new()
                .access_mode(DELETE)
                .share_mode(7)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(root)
        }

        #[test]
        fn open_system_root_without_delete_sharing() {
            let drive = system_drive();
            for letter in [drive.to_ascii_uppercase(), drive.to_ascii_lowercase()] {
                let root = VolumeRoot::open(letter).unwrap();
                let file = File::from(root.as_handle().try_clone_to_owned().unwrap());
                assert!(file.metadata().unwrap().is_dir());
            }

            let path = format!("{}:\\", drive as char);
            let root = VolumeRoot::open(drive).unwrap();
            let held = open_for_delete(path.as_ref());
            assert!(held.is_err(), "delete access was shared");
            drop(root);
            // Without DELETE on the root the share mode cannot be observed.
            if open_for_delete(path.as_ref()).is_ok() {
                assert_eq!(
                    held.unwrap_err().raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION)
                );
            }
        }

        #[test]
        fn query_caller_space_on_system_volume() {
            let root = VolumeRoot::open(system_drive()).unwrap();
            root.check_space(Layout::new(0).unwrap(), 0).unwrap();
            let error = root
                .check_space(Layout::new(MAX_SIZE).unwrap(), u64::MAX)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        }

        #[test]
        fn refuse_non_letters() {
            for drive in [
                0, b'0', b'9', b':', b'\\', b'/', b'?', b'@', b'[', b'`', b'{', 0x80, 0xff,
            ] {
                let error = VolumeRoot::open(drive).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{drive:#x}");
            }
        }

        struct Subst(String);

        impl Drop for Subst {
            fn drop(&mut self) {
                let result = Command::new("subst").args([&self.0, "/D"]).status();
                if !result.is_ok_and(|status| status.success()) && !std::thread::panicking() {
                    panic!("failed to remove SUBST mapping {}", self.0);
                }
            }
        }

        #[test]
        fn refuse_absent_and_substituted_drives() {
            let Some(letter) = unused_drive() else {
                writeln!(io::stderr().lock(), "gap: no unused drive letter in D-Z").unwrap();
                return;
            };
            assert!(VolumeRoot::open(letter).is_err());

            let target = std::env::current_dir().unwrap().join("src");
            let drive = format!("{}:", letter as char);
            assert!(
                Command::new("subst")
                    .arg(&drive)
                    .arg(&target)
                    .status()
                    .unwrap()
                    .success()
            );
            let mapping = Subst(drive);
            assert!(
                std::fs::metadata(format!("{}\\", mapping.0))
                    .unwrap()
                    .is_dir()
            );
            assert!(VolumeRoot::open(letter).is_err());
            drop(mapping);
        }
    }
}
