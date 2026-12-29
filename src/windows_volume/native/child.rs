//! Open one component beneath a held directory handle (docs/windows-020.md,
//! Resolve steps 3 and 4). A full-path open would follow intermediate junctions.
//! The parent listing, not the case-insensitive open, decides the spelling.

use super::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, IoStatusBlock, RtlNtStatusToDosError, SYNCHRONIZE,
    device_information, local_disk,
};
use crate::{
    recovery::{
        checkpoint::publication::{PARTIAL_PREFIX, stage_record},
        reconcile::Binding,
    },
    windows_path::single_component,
    windows_volume::{file_identity, listing::lists},
};
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::{
        AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle,
    },
    ptr::{null, null_mut},
};

use crate::{
    windows_account::Account,
    windows_acl::{Descriptor, require_private_acl},
};

const DELETE: u32 = 0x0001_0000;
const FILE_INTERNAL_INFORMATION: i32 = 6;
const FILE_RENAME_INFORMATION: i32 = 10;
pub(super) const READ_CONTROL: u32 = 0x0002_0000;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_SHARE_DELETE: u32 = 0x4;
const FILE_CREATE: u32 = 0x2;
const FILE_CREATED: usize = 0x2;
const FILE_OPEN: u32 = 0x1;
const FILE_OPENED: usize = 0x1;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_DONT_REPARSE: u32 = 0x1000;
const FILE_ID_BOTH_DIRECTORY_INFO: i32 = 10;
const FILE_ID_BOTH_DIRECTORY_RESTART_INFO: i32 = 11;
const ERROR_NO_MORE_FILES: i32 = 18;
const LISTING_LEN: usize = 64 * 1024;

/// The object type and sharing policy for a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildKind {
    Directory,
    File,
    /// A transfer source opened with read sharing only.
    Source,
}

#[repr(C)]
struct RenameInformation {
    replace_if_exists: u32,
    root_directory: RawHandle,
    name_bytes: u32,
    name: [u16; 255],
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: RawHandle,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

trait HandleInfo: Default {
    const CLASS: i32;
}

#[repr(C)]
#[derive(Default)]
struct BasicInfo {
    _creation_time: i64,
    _last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    _attributes: u32,
}

#[repr(C)]
#[derive(Default)]
struct StandardInfo {
    _allocation_size: i64,
    end_of_file: i64,
    links: u32,
    delete_pending: u8,
    directory: u8,
}

#[repr(C)]
#[derive(Default)]
struct AttributeTagInfo {
    attributes: u32,
    _reparse_tag: u32,
}

#[repr(C)]
#[derive(Debug, Default, PartialEq, Eq)]
struct IdInfo {
    volume_serial: u64,
    file_id: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct CaseSensitiveInfo {
    flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct HandleFileInformation {
    _attributes: u32,
    _times: [u32; 6],
    _volume_serial: u32,
    _size: [u32; 2],
    _links: u32,
    index_high: u32,
    index_low: u32,
}

#[repr(C, align(8))]
struct Listing([u8; LISTING_LEN]);

impl HandleInfo for BasicInfo {
    const CLASS: i32 = 0;
}

impl HandleInfo for StandardInfo {
    const CLASS: i32 = 1;
}

impl HandleInfo for AttributeTagInfo {
    const CLASS: i32 = 9;
}

impl HandleInfo for IdInfo {
    const CLASS: i32 = 18;
}

impl HandleInfo for CaseSensitiveInfo {
    const CLASS: i32 = 23;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationFile(
        handle: RawHandle,
        status: *mut IoStatusBlock,
        information: *mut u64,
        len: u32,
        class: i32,
    ) -> i32;
    fn NtSetInformationFile(
        handle: RawHandle,
        status: *mut IoStatusBlock,
        information: *const RenameInformation,
        len: u32,
        class: i32,
    ) -> i32;
    fn NtCreateFile(
        handle: *mut RawHandle,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea_buffer: *const c_void,
        ea_len: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(file: RawHandle, info: *mut HandleFileInformation) -> i32;
    fn GetFileInformationByHandleEx(
        file: RawHandle,
        class: i32,
        info: *mut c_void,
        len: u32,
    ) -> i32;
}

#[derive(Debug, PartialEq, Eq)]
pub struct SourceStamp {
    id: IdInfo,
    size: u64,
    last_write_time: i64,
    change_time: i64,
}

impl SourceStamp {
    /// Compare stamps only on immutable sources opened with [`ChildKind::Source`].
    /// The handle queries do not form an atomic snapshot.
    pub fn read(file: BorrowedHandle<'_>) -> io::Result<Self> {
        let standard: StandardInfo = query(file)?;
        if standard.directory != 0 || standard.delete_pending != 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let size = u64::try_from(standard.end_of_file).map_err(|_| io::ErrorKind::InvalidData)?;
        let basic: BasicInfo = query(file)?;
        Ok(Self {
            id: query(file)?,
            size,
            last_write_time: basic.last_write_time,
            change_time: basic.change_time,
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// Open one component of `parent` for reading. All kinds share reads and
/// deny delete sharing. Only [`ChildKind::Source`] denies write sharing
/// (docs/windows-020.md, Resolve step 5).
/// Refuse reparse points, delete-pending objects, the wrong
/// object type, remote or non-disk devices and a different volume.
/// Require case-insensitive directories on both sides of the open, and a
/// parent listing of exactly `name` under the opened file ID, so case and
/// 8.3 aliases fail as `Unsupported`. `parent` needs list access, and its
/// enumeration restarts, so concurrent calls sharing it may fail.
pub fn open_child(parent: BorrowedHandle<'_>, name: &str, kind: ChildKind) -> io::Result<File> {
    open(parent, name, Operation::Existing(kind, None))
}

/// Like [`open_child`], but require the account's private ACL on the child
/// and exactly one link for a file. The caller must check the parent separately.
pub fn open_private_child(
    parent: BorrowedHandle<'_>,
    name: &str,
    kind: ChildKind,
    account: &Account,
) -> io::Result<File> {
    open(parent, name, Operation::Existing(kind, Some(account)))
}

/// Create a new read/write file under a trusted, held parent. Never open
/// an existing entry. A failed handle check can leave an empty file behind.
pub fn create_private_file(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<File> {
    open(parent, name, Operation::CreatePrivateFile(account))
}

const METADATA_DIRECTORY: &str = ".lucifer";

/// Create a private `.lucifer` under a trusted parent. A failed handle
/// check can leave an empty directory behind.
pub fn create_metadata_directory(
    parent: BorrowedHandle<'_>,
    account: &Account,
) -> io::Result<File> {
    open(
        parent,
        METADATA_DIRECTORY,
        Operation::CreateMetadata(account),
    )
}

/// Open an existing `.lucifer` under a trusted parent and verify its private ACL.
pub fn open_metadata_directory(parent: BorrowedHandle<'_>, account: &Account) -> io::Result<File> {
    open(
        parent,
        METADATA_DIRECTORY,
        Operation::OpenMetadata(account, None),
    )
}

pub(super) fn recheck_metadata_directory(
    parent: BorrowedHandle<'_>,
    metadata: &File,
    account: &Account,
) -> io::Result<()> {
    open(
        parent,
        METADATA_DIRECTORY,
        Operation::OpenMetadata(account, Some(metadata)),
    )
    .map(drop)
}

/// Check that `name` under `parent` is still the held private `file`.
/// Validate `name` as [`open_child`] does, so reserved names fail as
/// `InvalidInput`. Reopen it read-only while sharing the held handle's
/// access, apply the exact listing, private ACL and single link checks, and
/// return `InvalidData` unless its live volume and file ID match `file`.
pub fn recheck_final(
    parent: BorrowedHandle<'_>,
    name: &str,
    file: &File,
    account: &Account,
) -> io::Result<()> {
    open(parent, name, Operation::RecheckFinal(file, account)).map(drop)
}

/// A private stage held open for reading, writing and rename in its original parent.
#[derive(Debug)]
pub struct StageFile<'a> {
    parent: BorrowedHandle<'a>,
    name: String,
    file: File,
}

impl<'a> StageFile<'a> {
    /// Create a new stage under a trusted parent. A failed check can leave an empty stage.
    pub fn create(parent: BorrowedHandle<'a>, nonce: u128, account: &Account) -> io::Result<Self> {
        Self::open(parent, nonce, Operation::CreateStage(account))
    }

    /// Reopen an existing stage only if its identity matches the saved LST1 record.
    pub fn reopen(
        parent: BorrowedHandle<'a>,
        nonce: u128,
        expected: [u8; 16],
        account: &Account,
    ) -> io::Result<Self> {
        let stage = Self::open(parent, nonce, Operation::OpenStage(account))?;
        if stage.identity()? != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(stage)
    }

    /// Append this stage's name and identity to LJB1 as LST1.
    pub fn receiver_header(&self, request: &Binding, canonical: &[u8]) -> io::Result<Vec<u8>> {
        stage_record::encode(request, canonical, &self.name, || self.identity())
    }

    /// Reopen the stage an LST1 record names. Reject a saved binding unequal
    /// to `request` as `InvalidData` before looking up the stage.
    pub fn reopen_receiver<'b>(
        parent: BorrowedHandle<'a>,
        bytes: &'b [u8],
        request: &Binding,
        account: &Account,
    ) -> io::Result<(Self, stage_record::ReceiverHeader<'b>)> {
        let saved = stage_record::decode(bytes)?;
        if saved.binding != *request {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((Self::reopen_saved(parent, &saved, account)?, saved))
    }

    pub(super) fn reopen_saved(
        parent: BorrowedHandle<'a>,
        saved: &stage_record::ReceiverHeader<'_>,
        account: &Account,
    ) -> io::Result<Self> {
        let nonce = saved
            .name
            .strip_prefix(PARTIAL_PREFIX)
            .and_then(|hex| u128::from_str_radix(hex, 16).ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        Self::reopen(parent, nonce, saved.identity, account)
    }

    fn open(parent: BorrowedHandle<'a>, nonce: u128, operation: Operation<'_>) -> io::Result<Self> {
        let name = format!("{PARTIAL_PREFIX}{nonce:032x}");
        let file = open(parent, &name, operation)?;
        Ok(Self { parent, name, file })
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub(super) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Return the volume serial and NTFS file reference as two big-endian
    /// u64s for LST1. Fail with `InvalidData` unless FileIdInfo holds a
    /// 64-bit reference equal to FileInternalInformation.
    pub fn identity(&self) -> io::Result<[u8; 16]> {
        ntfs_identity(&self.file)
    }

    /// Check that the generated name still holds this stage, as
    /// [`recheck_final`] does for an external name.
    pub fn recheck(&self, account: &Account) -> io::Result<()> {
        open(
            self.parent,
            &self.name,
            Operation::RecheckStage(&self.file, account),
        )
        .map(drop)
    }

    /// Rename within the held parent and return the original file for the final flush.
    /// The caller must verify the stage and persist intent under the parent lock first.
    pub fn rename_noreplace(self, name: &str) -> io::Result<File> {
        self.rename_held(name)?;
        Ok(self.file)
    }

    pub(super) fn recheck_renamed(&self, name: &str, account: &Account) -> io::Result<()> {
        if inspect_stage(self.parent, &self.name, account)?.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        recheck_final(self.parent, name, &self.file, account)
    }

    pub(super) fn rename_held(&self, name: &str) -> io::Result<()> {
        rename_noreplace(self.parent, &self.file, name)
    }
}

pub(super) fn rename_noreplace(
    parent: BorrowedHandle<'_>,
    file: &File,
    name: &str,
) -> io::Result<()> {
    if !single_component(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    require_case_insensitive(parent)?;
    let mut info = RenameInformation {
        replace_if_exists: 0,
        root_directory: parent.as_raw_handle(),
        name_bytes: 0,
        name: [0; 255],
    };
    for (index, unit) in name.encode_utf16().enumerate() {
        info.name[index] = unit;
        info.name_bytes += 2;
    }
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: Both handles and the counted FILE_RENAME_INFORMATION remain
    // live through the synchronous call. The status block is writable.
    let code = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status,
            &info,
            size_of::<RenameInformation>() as u32,
            FILE_RENAME_INFORMATION,
        )
    };
    if code != 0 {
        // SAFETY: RtlNtStatusToDosError only reads its integer argument.
        let error = unsafe { RtlNtStatusToDosError(code) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}

pub(super) fn open_profile_directory(parent: BorrowedHandle<'_>, name: &str) -> io::Result<File> {
    open(parent, name, Operation::ProfileDirectory)
}

enum Operation<'a> {
    ProbeDestination,
    ProfileDirectory,
    Existing(ChildKind, Option<&'a Account>),
    OpenJob(&'a Account),
    OpenForSync(&'a Account),
    CreatePrivateFile(&'a Account),
    CreateJournal(&'a Account),
    CreateStage(&'a Account),
    CreateImport(&'a Account),
    OpenStage(&'a Account),
    InspectStage(&'a Account),
    CreateMetadata(&'a Account),
    CreateSetup(&'a Account),
    CreatePrivateDirectory(&'a Account),
    OpenMetadata(&'a Account, Option<&'a File>),
    RecheckStage(&'a File, &'a Account),
    RecheckFinal(&'a File, &'a Account),
}

pub(super) fn create_journal(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<File> {
    open(parent, name, Operation::CreateJournal(account))
}

pub(super) fn open_journal(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<File> {
    open(parent, name, Operation::OpenForSync(account))
}

pub(super) fn open_job(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<Option<File>> {
    try_open(parent, name, Operation::OpenJob(account))
}

fn open(parent: BorrowedHandle<'_>, name: &str, operation: Operation<'_>) -> io::Result<File> {
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    try_open(parent, name, operation)?
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND))
}

pub(super) const SETUP: &str = ".xfer-agent.setup";

pub(super) fn create_setup(parent: BorrowedHandle<'_>, account: &Account) -> io::Result<File> {
    let dir = open(parent, SETUP, Operation::CreateSetup(account))?;
    open(
        dir.as_handle(),
        "root",
        Operation::CreatePrivateDirectory(account),
    )?;
    Ok(dir)
}

pub(super) fn open_agent_directory(parent: BorrowedHandle<'_>) -> io::Result<Option<File>> {
    try_open(parent, ".xfer-agent", Operation::ProfileDirectory)
}

pub(super) fn open_index_directory(parent: BorrowedHandle<'_>) -> io::Result<Option<File>> {
    try_open(parent, ".xfer", Operation::ProfileDirectory)
}

pub(super) fn create_index_directory(
    parent: BorrowedHandle<'_>,
    account: &Account,
) -> io::Result<File> {
    open(parent, ".xfer", Operation::CreatePrivateDirectory(account))
}

pub(super) fn create_import(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<File> {
    open(parent, name, Operation::CreateImport(account))
}

pub(super) fn try_open_private_file(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<Option<File>> {
    try_open(
        parent,
        name,
        Operation::Existing(ChildKind::Source, Some(account)),
    )
}

pub(super) fn inspect_stage(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<Option<File>> {
    try_open(parent, name, Operation::InspectStage(account))
}

pub(super) fn open_final_for_sync(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<Option<File>> {
    try_open(parent, name, Operation::OpenForSync(account))
}

pub(super) fn inspect_final(
    parent: BorrowedHandle<'_>,
    name: &str,
    account: &Account,
) -> io::Result<Option<File>> {
    try_open(
        parent,
        name,
        Operation::Existing(ChildKind::Source, Some(account)),
    )
}

pub(super) fn require_absent(parent: BorrowedHandle<'_>, name: &str) -> io::Result<()> {
    if absent(parent, name)? {
        Ok(())
    } else {
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

pub(super) fn absent(parent: BorrowedHandle<'_>, name: &str) -> io::Result<bool> {
    Ok(try_open(parent, name, Operation::ProbeDestination)?.is_none())
}

fn try_open(
    parent: BorrowedHandle<'_>,
    name: &str,
    operation: Operation<'_>,
) -> io::Result<Option<File>> {
    const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xc000_0034u32 as i32;
    let stage = matches!(
        operation,
        Operation::CreateStage(_) | Operation::OpenStage(_)
    );
    let valid_name = match operation {
        Operation::CreateMetadata(_) | Operation::OpenMetadata(..) => name == METADATA_DIRECTORY,
        Operation::RecheckStage(..) => true,
        Operation::InspectStage(_) => stage_record::validate_name(name).is_ok(),
        _ if stage => true,
        _ => single_component(name),
    };
    if !valid_name {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    require_case_insensitive(parent)?;
    let (kind, private, descriptor, held) = match operation {
        Operation::ProbeDestination => (ChildKind::File, None, None, None),
        Operation::ProfileDirectory => (ChildKind::Directory, None, None, None),
        Operation::OpenJob(account) | Operation::OpenStage(account) => {
            (ChildKind::File, Some(account), None, None)
        }
        Operation::InspectStage(account) | Operation::OpenForSync(account) => {
            (ChildKind::Source, Some(account), None, None)
        }
        Operation::Existing(kind, account) => (kind, account, None, None),
        Operation::CreatePrivateFile(account)
        | Operation::CreateImport(account)
        | Operation::CreateStage(account) => (
            ChildKind::File,
            Some(account),
            Some(Descriptor::private(account)?),
            None,
        ),
        Operation::CreateJournal(account) => (
            ChildKind::Source,
            Some(account),
            Some(Descriptor::private(account)?),
            None,
        ),
        Operation::CreateMetadata(account)
        | Operation::CreateSetup(account)
        | Operation::CreatePrivateDirectory(account) => (
            ChildKind::Directory,
            Some(account),
            Some(Descriptor::private(account)?),
            None,
        ),
        Operation::OpenMetadata(account, held) => (ChildKind::Directory, Some(account), None, held),
        Operation::RecheckStage(file, account) | Operation::RecheckFinal(file, account) => {
            (ChildKind::File, Some(account), None, Some(file))
        }
    };
    let (disposition, expected, write_access) = match descriptor {
        Some(_) if matches!(operation, Operation::CreateSetup(_)) => {
            (FILE_CREATE, FILE_CREATED, DELETE)
        }
        Some(_) if kind == ChildKind::Directory => (FILE_CREATE, FILE_CREATED, 0),
        Some(_) => (FILE_CREATE, FILE_CREATED, FILE_WRITE_DATA),
        None if stage || matches!(operation, Operation::OpenJob(_) | Operation::OpenForSync(_)) => {
            (FILE_OPEN, FILE_OPENED, FILE_WRITE_DATA)
        }
        None => (FILE_OPEN, FILE_OPENED, 0),
    };
    let wide: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(wide.len() * 2).map_err(|_| io::ErrorKind::InvalidInput)?;
    let object_name = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: wide.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        security_descriptor: descriptor.as_ref().map_or(null(), Descriptor::as_ptr),
        security_quality_of_service: null(),
    };
    let probe = matches!(operation, Operation::ProbeDestination);
    let (access, shape, share) = match kind {
        _ if probe => (0, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE),
        ChildKind::Directory => (
            FILE_LIST_DIRECTORY | FILE_TRAVERSE,
            FILE_DIRECTORY_FILE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        ),
        ChildKind::File if stage || matches!(operation, Operation::CreateImport(_)) => (
            FILE_READ_DATA | DELETE,
            FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ,
        ),
        ChildKind::File if held.is_some() => (
            FILE_READ_DATA,
            FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
        ChildKind::File => (
            FILE_READ_DATA,
            FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        ),
        ChildKind::Source => (FILE_READ_DATA, FILE_NON_DIRECTORY_FILE, FILE_SHARE_READ),
    };
    let mut handle: RawHandle = null_mut();
    let security_access = if private.is_some() || matches!(operation, Operation::ProfileDirectory) {
        READ_CONTROL
    } else {
        0
    };
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: parent stays borrowed, attributes, descriptor and name
    // outlive this synchronous call, and handle and status are writable.
    let code = unsafe {
        NtCreateFile(
            &mut handle,
            access | write_access | FILE_READ_ATTRIBUTES | SYNCHRONIZE | security_access,
            &attributes,
            &mut status,
            null(),
            0,
            share,
            disposition,
            shape | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    const STATUS_REPARSE_POINT_ENCOUNTERED: i32 = 0xc000_050bu32 as i32;
    if probe && code == STATUS_REPARSE_POINT_ENCOUNTERED {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    if code == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(None);
    }
    if code < 0 {
        // SAFETY: RtlNtStatusToDosError only reads its integer argument.
        let error = unsafe { RtlNtStatusToDosError(code) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if handle.is_null() || handle as isize == -1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: a successful NtCreateFile returned this handle, owned by no one.
    let child = File::from(unsafe { OwnedHandle::from_raw_handle(handle) });
    // STATUS_REPARSE can indicate success without opening or creating the requested file.
    if code != 0 || status.information != expected {
        return Err(io::ErrorKind::Unsupported.into());
    }
    if probe {
        return Ok(Some(child));
    }
    let tag: AttributeTagInfo = query(child.as_handle())?;
    let standard: StandardInfo = query(child.as_handle())?;
    let (device_type, characteristics) = device_information(&child)?;
    let id: IdInfo = query(child.as_handle())?;
    if tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || standard.delete_pending != 0
        || (standard.directory != 0) != (kind == ChildKind::Directory)
        || !local_disk(device_type, characteristics)
        || id.volume_serial != query::<IdInfo>(parent)?.volume_serial
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    if let Some(account) = private {
        require_private_acl(child.as_handle(), account)?;
        if standard.directory == 0 && standard.links != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    if kind == ChildKind::Directory {
        require_case_insensitive(child.as_handle())?;
    }
    require_listed(parent, &wide, &child)?;
    if let Some(held) = held
        && id != query(held.as_handle())?
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(child))
}

fn require_listed(parent: BorrowedHandle<'_>, name: &[u16], child: &File) -> io::Result<()> {
    let id = file_index(child)?;
    let mut listing = Box::new(Listing([0; LISTING_LEN]));
    let mut class = FILE_ID_BOTH_DIRECTORY_RESTART_INFO;
    loop {
        // SAFETY: parent stays borrowed and listing is a live writable
        // buffer of the size passed, aligned for FILE_ID_BOTH_DIR_INFO.
        let filled = unsafe {
            GetFileInformationByHandleEx(
                parent.as_raw_handle(),
                class,
                listing.0.as_mut_ptr().cast(),
                LISTING_LEN as u32,
            )
        };
        if filled == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES)
                || error.kind() == io::ErrorKind::NotFound
            {
                return Err(io::ErrorKind::Unsupported.into());
            }
            return Err(error);
        }
        if lists(&listing.0, name, id)? {
            return Ok(());
        }
        class = FILE_ID_BOTH_DIRECTORY_INFO;
    }
}

pub(super) fn ntfs_identity(file: &File) -> io::Result<[u8; 16]> {
    let id: IdInfo = query(file.as_handle())?;
    let mut internal = 0;
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: the synchronous handle stays open, and status and internal are
    // live writable buffers of their declared sizes for this synchronous call.
    let code = unsafe {
        NtQueryInformationFile(
            file.as_raw_handle(),
            &mut status,
            &mut internal,
            size_of::<u64>() as u32,
            FILE_INTERNAL_INFORMATION,
        )
    };
    if code != 0 {
        // SAFETY: RtlNtStatusToDosError only reads its integer argument.
        let error = unsafe { RtlNtStatusToDosError(code) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if status.information != size_of::<u64>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file_identity(id.volume_serial, id.file_id, internal)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn file_index(file: &File) -> io::Result<u64> {
    let mut info = HandleFileInformation::default();
    // SAFETY: file stays open and info is a live writable
    // BY_HANDLE_FILE_INFORMATION.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(info.index_high) << 32) | u64::from(info.index_low))
}

pub(super) fn require_case_insensitive(dir: BorrowedHandle<'_>) -> io::Result<()> {
    if query::<CaseSensitiveInfo>(dir)?.flags != 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
}

fn query<T: HandleInfo>(file: BorrowedHandle<'_>) -> io::Result<T> {
    let mut info = T::default();
    // SAFETY: file stays borrowed and info is a live writable buffer of the
    // size passed, laid out as T::CLASS requires.
    let found = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            T::CLASS,
            (&raw mut info).cast(),
            size_of::<T>() as u32,
        )
    };
    if found == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

#[cfg(test)]
pub(super) mod tests {
    use super::{ChildKind, open_child};
    use crate::{
        recovery::checkpoint::{
            Coordinator,
            batch::{RequestBudget, StageStore},
        },
        windows_account::Account,
        windows_volume::{SourceStamp, StageFile, create_private_file, recheck_final},
    };
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Read, Write},
        os::windows::{
            ffi::OsStrExt,
            fs::{OpenOptionsExt, symlink_dir, symlink_file},
            io::AsHandle,
        },
        path::{Path, PathBuf},
        process::Command,
    };

    const STAGE_NAME: &str = ".lucifer-partial-000000000000000000000000000000ab";
    const DIRECTORY_ACCESS: u32 = 0x0001 | 0x0020 | 0x0080 | 0x0010_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            Self::at(Self::path(test, std::process::id()))
        }

        fn path(test: &str, pid: u32) -> PathBuf {
            std::env::temp_dir().join(format!("lucifer-child-{test}-{pid}"))
        }

        fn at(root: PathBuf) -> Self {
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("dir")).unwrap();
            fs::write(root.join("dir").join("file.txt"), b"contents").unwrap();
            Self(root)
        }

        fn open(&self) -> File {
            open_with(&self.0, DIRECTORY_ACCESS).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open_with(path: &Path, access: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(access)
            .share_mode(7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    #[test]
    fn batch_record_read_bounds_private_bytes_and_rejects_aliases() -> io::Result<()> {
        use crate::multifile::windows::read_record;
        use io::ErrorKind::{InvalidData, InvalidInput, NotFound, Unsupported};

        let scratch = Scratch::new("batch-record");
        let account = Account::current()?;
        let root = scratch.open();
        let dir = super::create_metadata_directory(root.as_handle(), &account)?;
        let read = |name: &str, limit| read_record(&dir, &account, name, limit);
        assert_eq!(read("record", 3).unwrap_err().kind(), NotFound);
        assert_eq!(read("dir/record", 3).unwrap_err().kind(), InvalidInput);
        let mut writer = create_private_file(dir.as_handle(), "record", &account)?;
        writer.write_all(b"a\0\xff")?;
        assert_eq!(
            read("record", 3).unwrap_err().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION)
        );
        drop(writer);
        assert_eq!(read("RECORD", 3).unwrap_err().kind(), Unsupported);
        assert_eq!(read("record", 2).unwrap_err().kind(), InvalidData);
        assert_eq!(read("record", 3)?, b"a\0\xff");
        Ok(())
    }

    #[test]
    fn batch_destinations_check_windows_parents_and_names_without_writes() -> io::Result<()> {
        use crate::multifile::check_new_destinations;
        use io::ErrorKind::{AlreadyExists, InvalidInput, NotFound, PermissionDenied};

        let scratch = Scratch::new("batch-destinations");
        let account = Account::current()?;
        let parent = scratch.0.join("dir");
        set_acl(&scratch.0, "");
        set_acl(&parent, "");
        let open_base = |path: &Path| open_with(path, DIRECTORY_ACCESS | super::READ_CONTROL);
        let root = open_base(&scratch.0)?;
        let results = check_new_destinations(
            &root,
            &account,
            &[
                "dir/FILE.txt",
                "new",
                "missing/file",
                r"dir\file",
                "dir/NUL",
                "dir/資料",
            ],
        );
        assert_eq!(
            results
                .into_iter()
                .map(|r| r.map_err(|e| e.kind()))
                .collect::<Vec<_>>(),
            [
                Err(AlreadyExists),
                Ok(()),
                Err(NotFound),
                Err(InvalidInput),
                Err(InvalidInput),
                Ok(())
            ]
        );
        assert_eq!(names(&scratch.0)?, ["dir"]);
        assert_eq!(names(&parent)?, ["file.txt"]);

        fs::write(scratch.0.join("NEW"), b"late")?;
        set_acl(&parent, "(A;;FR;;;WD)");
        let after = check_new_destinations(&root, &account, &["dir/other", "new"]);
        assert_eq!(after[0].as_ref().unwrap_err().kind(), PermissionDenied);
        assert_eq!(after[1].as_ref().unwrap_err().kind(), AlreadyExists);
        let direct = check_new_destinations(&open_base(&parent)?, &account, &["other"]);
        assert_eq!(direct[0].as_ref().unwrap_err().kind(), PermissionDenied);
        assert_eq!(fs::read(parent.join("file.txt"))?, b"contents");
        assert_eq!(names(&parent)?, ["file.txt"]);
        Ok(())
    }

    #[test]
    fn pull_inspection_requires_a_private_parent_and_leaves_no_records() -> io::Result<()> {
        use crate::windows_volume::inspect_local_destination;

        let scratch = Scratch::at(format!("lucifer-pull-inspect-{}", std::process::id()).into());
        let parent = scratch.0.join("dir");
        let account = Account::current()?;
        let inspect = |name: &str| inspect_local_destination(&parent.join(name), &account);
        let file = parent.join("file.txt");
        set_acl(&file, "");
        set_acl(&parent, "");
        assert_eq!(fs::read(&file)?, b"contents");
        inspect("new")?;
        assert_eq!(fs::read_dir(&parent)?.count(), 1);
        assert_eq!(
            inspect("FILE.txt").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&file)?, b"contents");
        set_acl(&parent, "(A;;FR;;;WD)");
        assert_eq!(
            inspect("new").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read_dir(&parent)?.count(), 1);
        Ok(())
    }

    #[test]
    fn inspect_preparation_reads_the_exact_alias_then_checks_the_local_side() -> io::Result<()> {
        use super::super::{PrepareInspectError, ProfilePath};
        use crate::{
            control::inspect::Remote, recovery::reconcile::Direction, sender::SourceError,
        };

        let scratch = Scratch::new("prepare-inspect");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let profile = ProfilePath::open_path(path).unwrap();
        let pair = crate::account_format::PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        profile.import(&account, "lab", &pair, || Ok(()))?;
        let chain = profile.open_index(&account).unwrap();
        let index = path.join(".xfer");
        let parent = path.join("dir");
        let file = parent.join("file.txt");
        set_acl(&file, "");
        set_acl(&parent, "");
        let records = |directory: &Path| -> io::Result<Vec<_>> {
            fs::read_dir(directory)?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect()
        };
        let before = (records(&index)?, records(&parent)?);
        let prepare = |alias: &str, direction, local: &Path| {
            chain.prepare_inspect(&account, alias, direction, local)
        };

        assert!(matches!(
            prepare("Lab", Direction::Pull, &parent.join("FILE.txt")),
            Err(PrepareInspectError::MissingPrincipals)
        ));
        let (ids, remote) = prepare("lab", Direction::Push, &file).unwrap();
        assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
        assert!(matches!(remote, Remote::Push(layout) if layout.size() == 8));
        assert!(matches!(
            prepare("lab", Direction::Push, &parent.join("missing")),
            Err(PrepareInspectError::Source(SourceError::Io(e)))
                if e.kind() == io::ErrorKind::NotFound
        ));
        let (ids, remote) = prepare("lab", Direction::Pull, &parent.join("new")).unwrap();
        assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
        assert!(matches!(remote, Remote::Pull));
        assert!(matches!(
            prepare("lab", Direction::Pull, &parent.join("FILE.txt")),
            Err(PrepareInspectError::Destination(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!((records(&index)?, records(&parent)?), before);
        assert_eq!(fs::read(&file)?, b"contents");
        Ok(())
    }

    #[test]
    fn dry_run_contacts_the_imported_peer_only_after_local_checks() -> io::Result<()> {
        use super::super::{
            InspectError, PrepareInspectError, ProfileError, ProfilePath, inspect_with,
        };
        use crate::{
            account_format::PushPrincipals,
            control::inspect::{MAX_PULL_NAME, MAX_PUSH_NAME, Refusal, Remote},
            recovery::reconcile::Direction,
        };

        let scratch = Scratch::new("dry-run");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let profile = || ProfilePath::open_path(path).unwrap();
        let index = || profile().open_index(&account);
        let parent = path.join("dir");
        let file = parent.join("file.txt");
        let over_push = format!("{}é", "x".repeat(MAX_PUSH_NAME - 1));
        let over_pull = format!("{}é", "x".repeat(MAX_PULL_NAME - 1));
        for (alias, direction, name) in [
            ("-lab", Direction::Pull, "file"),
            ("lab", Direction::Push, "../file"),
            ("lab", Direction::Push, &over_push),
            ("lab", Direction::Pull, &over_pull),
        ] {
            let result = inspect_with(
                || panic!("unexpected index access"),
                &account,
                alias,
                direction,
                &file,
                name,
                |_, _, _, _, _| panic!("unexpected SSH"),
            );
            assert!(matches!(result, Err(InspectError::InvalidInput)));
        }

        let local_error = |alias, direction, name| {
            inspect_with(
                index,
                &account,
                alias,
                direction,
                &file,
                name,
                |_, _, _, _, _| panic!("unexpected SSH"),
            )
        };

        assert!(matches!(
            local_error("lab", Direction::Pull, &over_push),
            Err(InspectError::Profile(ProfileError::MissingIndexDirectory))
        ));
        assert!(matches!(
            local_error("lab", Direction::Push, "out/data"),
            Err(InspectError::Profile(ProfileError::MissingIndexDirectory))
        ));
        let pair = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        profile().import(&account, "lab", &pair, || Ok(()))?;
        assert!(matches!(
            local_error("Lab", Direction::Push, "out/data"),
            Err(InspectError::Prepare(
                PrepareInspectError::MissingPrincipals
            ))
        ));
        set_acl(&file, "");
        set_acl(&parent, "");
        assert!(matches!(
            local_error("lab", Direction::Pull, "out/data"),
            Err(InspectError::Prepare(PrepareInspectError::Destination(e)))
                if e.kind() == io::ErrorKind::AlreadyExists
        ));

        let result = inspect_with(
            index,
            &account,
            "lab",
            Direction::Push,
            &file,
            "out/data",
            |_, alias, ids, remote, name| {
                assert_eq!((alias, name), ("lab", "out/data"));
                assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
                assert!(matches!(remote, Remote::Push(layout) if layout.size() == 8));
                Ok(Err(Refusal::Denied))
            },
        );
        assert!(matches!(
            result,
            Err(InspectError::Refused(Refusal::Denied))
        ));
        let result = inspect_with(
            index,
            &account,
            "lab",
            Direction::Pull,
            &parent.join("new"),
            "in/data",
            |_, _, _, remote, _| {
                assert!(matches!(remote, Remote::Pull));
                Err(io::ErrorKind::TimedOut.into())
            },
        );
        assert!(matches!(result, Err(InspectError::Ssh(e)) if e.kind() == io::ErrorKind::TimedOut));
        let accepted = inspect_with(
            index,
            &account,
            "lab",
            Direction::Pull,
            &parent.join("new"),
            "in/data",
            |_, alias, _, remote, name| {
                assert_eq!((alias, name), ("lab", "in/data"));
                assert!(matches!(remote, Remote::Pull));
                Ok(Ok(crate::layout::Layout::new(42).unwrap()))
            },
        );
        assert_eq!(accepted.unwrap().size(), 42);
        assert!(!parent.join("new").try_exists()?);
        Ok(())
    }

    #[test]
    fn sender_inspection_checks_names_and_size_without_reading_contents() {
        use crate::sender::windows::{Error, RootedSource};

        const ERROR_LOCK_VIOLATION: i32 = 33;
        let scratch = Scratch::at(format!("lucifer-inspect-{}", std::process::id()).into());
        let root = scratch.open();
        let path = scratch.0.join("dir/file.txt");
        let locked = File::open(&path).unwrap();
        locked.try_lock().unwrap();
        let mut reader = File::open(&path).unwrap();
        assert_eq!(
            reader.read(&mut [0]).unwrap_err().raw_os_error(),
            Some(ERROR_LOCK_VIOLATION)
        );
        assert_eq!(RootedSource::inspect_local(&path).unwrap().size(), 8);
        let inspect = |name| RootedSource::inspect(root.as_handle(), name);
        assert_eq!(inspect("dir/file.txt").unwrap().size(), 8);
        assert!(matches!(inspect(r"dir\file.txt"), Err(Error::Unsupported)));
        assert!(matches!(
            RootedSource::inspect_local(&scratch.0.join(r"dir\.\file.txt")),
            Err(Error::Unsupported)
        ));
        let results = crate::multifile::inspect_sources(&root, &[r"dir\file.txt", "dir/file.txt"]);
        assert_eq!(results.len(), 2);
        assert!(matches!(&results[0], Err(Error::Unsupported)));
        assert_eq!(results[1].as_ref().unwrap().size(), 8);
        drop(locked);
        let _writer = open_with(&path, FILE_WRITE_DATA).unwrap();
        assert!(matches!(
            inspect("dir/file.txt"),
            Err(Error::Io(e)) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
        ));
    }

    #[test]
    fn rooted_sender_keeps_the_source_and_ancestors_until_confirmation() {
        use crate::{
            manifest::Manifest,
            recovery::checkpoint::batch::{Attempt, Request},
            sender::windows::RootedSource,
        };
        let scratch = Scratch::new("sender");
        let root = scratch.open();
        let source = RootedSource::plan(root.as_handle(), "dir/file.txt", None).unwrap();
        let manifest = Manifest::parse(source.canonical(), None).unwrap();
        assert_eq!(manifest.file_digest(), blake3::hash(b"contents").as_bytes());
        let id = manifest.id();
        let attempt = Attempt { job: 1, nonce: 2 };
        let directory = scratch.0.join("dir");
        let path = directory.join("file.txt");
        let confirmed = source
            .transfer(attempt, |sender| {
                for (name, access) in [(&directory, DELETE), (&path, FILE_WRITE_DATA)] {
                    assert_eq!(
                        open_with(name, access).unwrap_err().raw_os_error(),
                        Some(ERROR_SHARING_VIOLATION)
                    );
                }
                assert_eq!(
                    sender.serve(Request {
                        attempt,
                        number: 1,
                        index: 0
                    })?,
                    b"contents"
                );
                Ok(())
            })
            .unwrap();
        assert!(confirmed.attempt == attempt);
        assert_eq!(confirmed.manifest_id, id);
        open_with(&directory, DELETE).unwrap();
        open_with(&path, FILE_WRITE_DATA).unwrap();
    }

    #[test]
    fn changed_write_time_prevents_sender_confirmation() {
        use crate::{
            recovery::checkpoint::batch::Attempt,
            sender::windows::{Error, RootedSource},
        };
        use std::time::{Duration, UNIX_EPOCH};

        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        let scratch = Scratch::new("sender-time");
        let root = scratch.open();
        let source = RootedSource::plan(root.as_handle(), "dir/file.txt", None).unwrap();
        let result = source.transfer(Attempt { job: 3, nonce: 4 }, |_| {
            let attributes =
                open_with(&scratch.0.join("dir/file.txt"), FILE_WRITE_ATTRIBUTES).unwrap();
            attributes
                .set_modified(UNIX_EPOCH + Duration::from_secs(1))
                .unwrap();
            Ok(())
        });
        assert!(matches!(result, Err(Error::Changed)));
    }

    fn short_leaf(path: &Path) -> String {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetShortPathNameW(long: *const u16, short: *mut u16, len: u32) -> u32;
        }
        let long: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut short = vec![0; 32 * 1024];
        // SAFETY: long is NUL-terminated and len is short's capacity.
        let len =
            unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), short.len() as u32) };
        assert!(
            len != 0 && (len as usize) < short.len(),
            "{path:?}: {}",
            io::Error::last_os_error()
        );
        let short = String::from_utf16(&short[..len as usize]).unwrap();
        short.rsplit('\\').next().unwrap().to_owned()
    }

    #[test]
    fn stage_identity_matches_an_independent_open() {
        let scratch = Scratch::new("identity");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        let identity = stage.identity().unwrap();
        let reopened = File::open(scratch.0.join(STAGE_NAME)).unwrap();
        let serial = super::query::<super::IdInfo>(parent.as_handle()).unwrap();
        assert_eq!(identity[..8], serial.volume_serial.to_be_bytes());
        assert_eq!(
            identity[8..],
            super::file_index(&reopened).unwrap().to_be_bytes()
        );
    }

    #[test]
    fn reopened_stage_can_resume_and_publish_with_exclusive_access() {
        let scratch = Scratch::new("resume-stage");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        stage.file().write_all(b"first").unwrap();
        let identity = stage.identity().unwrap();
        drop(stage);

        let resumed = StageFile::reopen(parent.as_handle(), 0xab, identity, &account).unwrap();
        for access in [FILE_WRITE_DATA, DELETE] {
            let error = open_with(&scratch.0.join(STAGE_NAME), access).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        }
        let mut bytes = Vec::new();
        resumed.file().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"first");
        resumed.file().write_all(b" second").unwrap();
        resumed.rename_noreplace("final").unwrap();
        assert_eq!(fs::read(scratch.0.join("final")).unwrap(), b"first second");
    }

    #[test]
    fn reopening_a_missing_or_replaced_stage_preserves_both_files() {
        let scratch = Scratch::new("replace-stage");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        stage.file().write_all(b"original").unwrap();
        let identity = stage.identity().unwrap();
        stage.rename_noreplace("saved").unwrap();
        let reopen = || StageFile::reopen(parent.as_handle(), 0xab, identity, &account);
        assert_eq!(reopen().unwrap_err().kind(), io::ErrorKind::NotFound);
        let replacement = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        replacement.file().write_all(b"replacement").unwrap();
        drop(replacement);
        assert_eq!(reopen().unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            fs::read(scratch.0.join(STAGE_NAME)).unwrap(),
            b"replacement"
        );
        assert_eq!(fs::read(scratch.0.join("saved")).unwrap(), b"original");
    }

    #[test]
    fn fresh_receiver_initializes_only_missing_metadata_and_keeps_one_lock() -> io::Result<()> {
        use crate::windows_volume::LockedReceiverParent;

        let account = Account::current()?;
        let scratch = Scratch::new("fresh-metadata");
        let anchor = scratch.open();
        let destination = scratch.0.join("destination");
        drop(super::create_metadata_directory(
            anchor.as_handle(),
            &account,
        )?);
        fs::rename(scratch.0.join(".lucifer"), &destination)?;
        let metadata = destination.join(".lucifer");
        let lock = metadata.join("lock");
        let query = || LockedReceiverParent::open(anchor.as_handle(), "destination", &account);
        let fresh =
            || LockedReceiverParent::open_or_create(anchor.as_handle(), "destination", &account);

        assert!(matches!(query(), Err(e) if e.kind() == io::ErrorKind::NotFound));
        assert!(!metadata.try_exists()?);
        let held = fresh()?;
        assert_eq!(fs::metadata(&lock)?.len(), 0);
        assert!(matches!(fresh(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert!(matches!(query(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        drop(held);
        drop(query()?);

        fs::remove_file(&lock)?;
        assert!(matches!(query(), Err(e) if e.kind() == io::ErrorKind::NotFound));
        assert!(!lock.try_exists()?);
        drop(fresh()?);
        let id = super::ntfs_identity(&File::open(&lock)?)?;
        drop(fresh()?);
        assert_eq!(super::ntfs_identity(&File::open(&lock)?)?, id);
        fs::write(&lock, b"keep")?;
        assert!(matches!(fresh(), Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
        assert_eq!(fs::read(lock)?, b"keep");
        Ok(())
    }

    fn receiver_fixture(
        label: &str,
        variable: &str,
        account: &Account,
    ) -> io::Result<(Option<Scratch>, File)> {
        let child = std::env::var(variable)
            .ok()
            .map(|pid| pid.parse::<u32>().unwrap());
        if let Some(pid) = child {
            let root = Scratch::path(label, pid);
            return Ok((None, open_with(&root, DIRECTORY_ACCESS)?));
        }
        let (scratch, anchor) = new_receiver_fixture(label, account)?;
        Ok((Some(scratch), anchor))
    }

    fn new_receiver_fixture(label: &str, account: &Account) -> io::Result<(Scratch, File)> {
        let scratch = Scratch::new(label);
        let anchor = scratch.open();
        drop(super::create_metadata_directory(
            anchor.as_handle(),
            account,
        )?);
        fs::rename(scratch.0.join(".lucifer"), scratch.0.join("destination"))?;
        let parent = super::open_private_child(
            anchor.as_handle(),
            "destination",
            ChildKind::Directory,
            account,
        )?;
        let metadata = super::create_metadata_directory(parent.as_handle(), account)?;
        create_private_file(metadata.as_handle(), "lock", account)?;
        Ok((scratch, anchor))
    }

    const RECEIVER_READY: &str = "lucifer-receiver-ready";

    fn wait_for_kill() -> ! {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "\n{RECEIVER_READY}").unwrap();
        stdout.flush().unwrap();
        drop(stdout);
        let _ = io::stdin().read(&mut [0]);
        std::process::exit(73);
    }

    fn kill_locked_receiver(
        test: &str,
        variable: &str,
        anchor: &File,
        account: &Account,
    ) -> io::Result<()> {
        use crate::windows_volume::LockedReceiverParent;
        use std::{
            io::{BufRead, BufReader},
            process::{Child, Stdio},
        };

        struct Reap(Child);
        impl Drop for Reap {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut child = Reap(
            Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg(format!("windows_volume::native::child::tests::{test}"))
                .arg("--nocapture")
                .env(variable, std::process::id().to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let stdout = child.0.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut lines = BufReader::new(stdout).lines();
        loop {
            match lines.next().transpose()? {
                Some(line) if line == RECEIVER_READY => break,
                Some(_) => {}
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        assert!(child.0.try_wait()?.is_none());
        assert!(matches!(
            LockedReceiverParent::open(anchor.as_handle(), "destination", account),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock
        ));
        child.0.kill()?;
        let status = child.0.wait()?;
        assert!(!status.success());
        assert_ne!(status.code(), Some(73));
        Ok(())
    }

    #[test]
    fn initial_flush_failure_blocks_fresh_receiver() -> io::Result<()> {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                journal::receiver::Publication,
                reconcile::{Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_INITIAL_FLUSH";
        const POINT: &str = "LUCIFER_TEST_INITIAL_POINT";
        let account = Account::current()?;
        for point in ["stage", "header"] {
            if std::env::var_os(CHILD).is_some() && std::env::var(POINT).unwrap() != point {
                continue;
            }
            let (scratch, anchor) = receiver_fixture(&format!("initial-{point}"), CHILD, &account)?;
            if scratch.is_some() {
                let status = Command::new(std::env::current_exe()?)
                    .arg("--exact")
                    .arg("windows_volume::native::child::tests::initial_flush_failure_blocks_fresh_receiver")
                    .env(CHILD, std::process::id().to_string())
                    .env(POINT, point)
                    .status()?;
                assert_eq!(status.code(), Some(78));
            }
            let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
            let digest = *blake3::hash(b"a").as_bytes();
            let canonical = manifest::encode(Layout::new(1).unwrap(), &digest, &[digest]).unwrap();
            let request = Binding {
                job: 1,
                initiator: b"alice",
                agent: b"bob",
                direction: Direction::Push,
                source: b"source",
                parent: held.parent_id(),
                final_name: "result",
                manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
                expected: Some(digest),
                no_replace: true,
            };
            let Some(scratch) = scratch else {
                let mut stage_synced = false;
                let result = held.create_with_sync(&request, &canonical, 42, |file| {
                    if point == "header" && !stage_synced {
                        file.sync_all()?;
                        stage_synced = true;
                        return Ok(());
                    }
                    if point == "header" {
                        assert!(file.metadata()?.len() > 0);
                    } else {
                        assert_eq!(file.metadata()?.len(), 0);
                    }
                    Err(io::ErrorKind::StorageFull.into())
                });
                assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::StorageFull));
                assert_eq!(stage_synced, point == "header");
                std::process::exit(78);
            };
            let path = scratch.0.join("destination");
            assert!(!path.join(request.final_name).try_exists()?);
            assert_eq!(fs::read_dir(&path)?.count(), 2);
            if point == "stage" {
                let journal = path
                    .join(".lucifer")
                    .join(format!("job-{:032x}", request.job));
                assert!(!journal.try_exists()?);
                assert!(matches!(
                    held.resume_receiver(&request, 43),
                    Err(crate::recovery::RecoveryError::Io(e)) if e.kind() == io::ErrorKind::NotFound
                ));
                let retry = held.create_receiver(&request, &canonical, 44)?;
                assert_eq!(retry.bitmap().missing().collect::<Vec<_>>(), [0]);
                continue;
            }
            let saved = held.read_journal(request.job)?;
            let (header, replay) = held.replay(&saved, &request)?;
            assert_eq!(header.consumed, saved.len());
            assert_eq!(replay.publication, Publication::Staging);
            assert_eq!(replay.checkpoints.generation, 0);
            assert!(replay.checkpoints.recorded.is_empty());
            assert!(fs::read(path.join(header.name))?.is_empty());
            assert!(matches!(
                held.create_receiver(&request, &canonical, 43),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists
            ));
            assert_eq!(held.read_journal(request.job)?, saved);
            let receiver = held.resume_receiver(&request, 44).unwrap();
            assert_eq!(receiver.bitmap().missing().collect::<Vec<_>>(), [0]);
        }
        Ok(())
    }

    #[test]
    fn fresh_receiver_resumes_after_exit_at_first_ack() -> io::Result<()> {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                checkpoint::{SourceConfirmation, batch::Attempt},
                journal::receiver::Publication,
                reconcile::{Action, Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_FRESH_RECEIVER";
        let account = Account::current()?;
        let (scratch, anchor) = receiver_fixture("fresh-receiver", CHILD, &account)?;
        if scratch.is_some() {
            let status = Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg("windows_volume::native::child::tests::fresh_receiver_resumes_after_exit_at_first_ack")
                .env(CHILD, std::process::id().to_string())
                .status()?;
            assert_eq!(status.code(), Some(75));
        }
        let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        let layout = Layout::new(1).unwrap();
        let digest = *blake3::hash(b"a").as_bytes();
        let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"bob",
            direction: Direction::Push,
            source: b"source",
            parent: held.parent_id(),
            final_name: "result",
            manifest_id: manifest.id(),
            expected: Some(digest),
            no_replace: true,
        };

        let Some(scratch) = scratch else {
            for invalid in [
                Binding {
                    parent: b"other",
                    ..request
                },
                Binding {
                    expected: Some([0; 32]),
                    ..request
                },
                Binding {
                    no_replace: false,
                    ..request
                },
                Binding {
                    final_name: "NUL",
                    ..request
                },
            ] {
                assert!(
                    matches!(held.create_receiver(&invalid, &canonical, 41), Err(e) if e.kind() == io::ErrorKind::InvalidInput)
                );
            }
            let name = format!("job-{:032x}", request.job);
            let attempt = Attempt {
                job: request.job,
                nonce: 42,
            };
            let mut receiver = held.create_receiver(&request, &canonical, attempt.nonce)?;
            assert_eq!(receiver.bitmap().missing().collect::<Vec<_>>(), [0]);
            assert!(matches!(
                super::open_job(held.metadata(), &name, &account),
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
            ));
            let mut batch = receiver.batch(&manifest).unwrap();
            let assignment = batch.request(attempt, 0).unwrap();
            batch.receive(assignment, b"a").unwrap();
            let ack = batch.finish()?;
            assert_eq!(ack.generation(), 1);
            assert_eq!(ack.indices(), [0]);

            std::process::exit(75);
        };
        let path = scratch.0.join("destination");
        let saved = held.read_journal(request.job)?;
        let (header, replay) = held.replay(&saved, &request)?;
        assert_eq!(replay.publication, Publication::Staging);
        assert_eq!(replay.valid_end, saved.len());
        assert_eq!(replay.checkpoints.generation, 1);
        assert_eq!(replay.checkpoints.recorded, [0]);
        assert!(matches!(
            held.create_receiver(&request, &canonical, 43),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(held.read_journal(request.job)?, saved);
        assert_eq!(fs::read(path.join(header.name))?, b"a");
        assert!(!path.join(request.final_name).try_exists()?);
        assert_eq!(fs::read_dir(&path)?.count(), 2);

        let attempt = Attempt {
            job: request.job,
            nonce: 44,
        };
        let mut receiver = held.resume_receiver(&request, attempt.nonce).unwrap();
        assert_eq!(receiver.bitmap().missing().next(), None);
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        receiver
            .commit(&manifest, Some(confirmed), request.expected.as_ref())
            .unwrap();
        drop(receiver);
        assert_eq!(held.query_publication(&request).unwrap(), Action::Completed);
        let other = Binding { job: 2, ..request };
        assert!(matches!(
            held.create_receiver(&other, &canonical, 45),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read_dir(&path)?.count(), 2);
        assert_eq!(fs::read(path.join(request.final_name))?, b"a");
        assert!(!path.join(header.name).try_exists()?);
        Ok(())
    }

    #[test]
    fn repaired_chunk_survives_exit_after_ack_and_publishes_after_restart() -> io::Result<()> {
        restart_repaired_chunk(RepairExit::Ack)
    }

    #[test]
    fn failed_readback_sync_leaves_the_repaired_stage_without_intent() -> io::Result<()> {
        restart_repaired_chunk(RepairExit::FailedReadbackSync)
    }

    #[test]
    fn failed_new_intent_sync_leaves_the_repaired_stage_for_retry() -> io::Result<()> {
        restart_repaired_chunk(RepairExit::FailedIntentSync)
    }

    #[test]
    fn repaired_push_recovers_after_kill_between_intent_sync_and_rename() -> io::Result<()> {
        restart_repaired_chunk(RepairExit::KillAfterIntentSync)
    }

    #[test]
    fn repaired_push_is_complete_after_receiver_exits_on_lost_done() -> io::Result<()> {
        restart_repaired_chunk(RepairExit::LostDone)
    }

    #[derive(Clone, Copy)]
    enum RepairExit {
        KillAfterIntentSync,
        Ack = 75,
        FailedIntentSync = 77,
        LostDone = 78,
        FailedReadbackSync = 79,
    }

    fn restart_repaired_chunk(stop: RepairExit) -> io::Result<()> {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                checkpoint::{
                    SourceConfirmation, batch::Attempt, confirmation, publication::Error,
                },
                journal::{self, receiver::Publication},
                reconcile::{Action, Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_REPAIR_ACK";
        let (label, test, generation) = match stop {
            RepairExit::FailedReadbackSync => (
                "repair-readback",
                "failed_readback_sync_leaves_the_repaired_stage_without_intent",
                4,
            ),
            RepairExit::Ack => (
                "repair-ack",
                "repaired_chunk_survives_exit_after_ack_and_publishes_after_restart",
                4,
            ),
            RepairExit::KillAfterIntentSync => (
                "repair-kill-intent",
                "repaired_push_recovers_after_kill_between_intent_sync_and_rename",
                3,
            ),
            RepairExit::LostDone => (
                "repair-lost-done",
                "repaired_push_is_complete_after_receiver_exits_on_lost_done",
                3,
            ),
            RepairExit::FailedIntentSync => (
                "repair-intent",
                "failed_new_intent_sync_leaves_the_repaired_stage_for_retry",
                3,
            ),
        };
        let account = Account::current()?;
        let (scratch, anchor) = receiver_fixture(label, CHILD, &account)?;
        if scratch.is_some() && matches!(stop, RepairExit::KillAfterIntentSync) {
            kill_locked_receiver(test, CHILD, &anchor, &account)?;
        } else if scratch.is_some() {
            let status = Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg(format!("windows_volume::native::child::tests::{test}"))
                .env(CHILD, std::process::id().to_string())
                .status()?;
            assert_eq!(status.code(), Some(stop as i32));
        }
        let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        let layout = Layout::new(1).unwrap();
        let digest = *blake3::hash(b"a").as_bytes();
        let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"bob",
            direction: Direction::Push,
            source: b"source",
            parent: held.parent_id(),
            final_name: "result",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        if scratch.is_none() {
            let name = format!("job-{:032x}", request.job);
            {
                let stage = StageFile::create(held.parent(), 0xab, &account)?;
                stage.file().write_all(b"b")?;
                stage.file().sync_all()?;
                let mut file = create_private_file(held.metadata(), &name, &account)?;
                file.write_all(&stage.receiver_header(&request, &canonical)?)?;
                file.write_all(&journal::encode(layout, 1, &[0])?)?;
                file.sync_all()?;
            }
            let attempt = Attempt {
                job: request.job,
                nonce: 42,
            };
            let mut receiver = held.resume_receiver(&request, attempt.nonce).unwrap();
            assert!(matches!(
                super::open_journal(held.metadata(), &name, &account),
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
            ));
            let mut batch = receiver.batch(&manifest).unwrap();
            let assignment = batch.request(attempt, 0).unwrap();
            batch.receive(assignment, b"a").unwrap();
            let ack = batch.finish()?;
            assert_eq!(ack.generation(), 3);
            assert_eq!(ack.indices(), [0]);
            use super::super::staging::SYNC_NEW_INTENT;
            let confirmed = SourceConfirmation {
                attempt,
                manifest_id: manifest.id(),
            };
            match stop {
                RepairExit::FailedReadbackSync => {
                    use crate::recovery::readback;

                    readback::SYNC_STAGE
                        .set(|_| Err(io::ErrorKind::StorageFull.into()))
                        .unwrap();
                    assert!(matches!(
                        receiver.commit(&manifest, Some(confirmed), None),
                        Err(Error::Verification(readback::Error::Io(e)))
                            if e.kind() == io::ErrorKind::StorageFull
                    ));
                    std::process::exit(stop as i32);
                }
                RepairExit::Ack => std::process::exit(stop as i32),
                RepairExit::LostDone => {
                    use crate::recovery::checkpoint::publication::StdioError;

                    let mut input = Vec::new();
                    confirmation::write(&mut input, 1, confirmed)?;
                    let result = receiver.commit_over_stdio(
                        &manifest,
                        None,
                        1,
                        &mut input.as_slice(),
                        &mut &mut [][..],
                    );
                    assert!(matches!(
                        result,
                        Err(StdioError::Published(e)) if e.kind() == io::ErrorKind::WriteZero
                    ));
                    std::process::exit(stop as i32);
                }
                RepairExit::KillAfterIntentSync => {
                    SYNC_NEW_INTENT
                        .set(|file| {
                            file.sync_all()?;
                            wait_for_kill()
                        })
                        .unwrap();
                    receiver.commit(&manifest, Some(confirmed), None).unwrap();
                    panic!("commit returned before the parent killed the receiver");
                }
                RepairExit::FailedIntentSync => {
                    SYNC_NEW_INTENT
                        .set(|_| Err(io::ErrorKind::StorageFull.into()))
                        .unwrap();
                    assert!(matches!(
                        receiver.commit(&manifest, Some(confirmed), None),
                        Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::StorageFull
                    ));
                    std::process::exit(stop as i32);
                }
            }
        }

        let saved = held.read_journal(request.job)?;
        let (_, replay) = held.replay(&saved, &request)?;
        assert_eq!(replay.valid_end, saved.len());
        assert_eq!(replay.checkpoints.generation, 3);
        assert_eq!(replay.checkpoints.recorded, [0]);
        let attempt = Attempt {
            job: request.job,
            nonce: 43,
        };
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        let path = scratch.as_ref().unwrap().0.join("destination");
        let completion = match stop {
            RepairExit::LostDone => {
                assert_eq!(replay.publication, Publication::Receipt);
                assert_eq!(held.query_publication(&request).unwrap(), Action::Completed);
                let mut done = Vec::new();
                held.confirm_push(&request, attempt.nonce)
                    .unwrap()
                    .unwrap()
                    .write(&mut done, 3)?;
                confirmation::read_completion(&mut done.as_slice(), attempt, 3, digest)?;
                assert_eq!(held.read_journal(request.job)?, saved);
                assert!(!path.join(STAGE_NAME).try_exists()?);
                assert_eq!(fs::read(path.join(request.final_name))?, b"a");
                return Ok(());
            }
            RepairExit::Ack | RepairExit::FailedReadbackSync => {
                assert_eq!(replay.publication, Publication::Staging);
                assert!(
                    held.confirm_push(&request, attempt.nonce)
                        .unwrap()
                        .is_none()
                );
                let other = Binding {
                    source: b"other",
                    ..request
                };
                assert!(matches!(
                    held.confirm_push(&other, attempt.nonce),
                    Err(Error::Conflict(_))
                ));
                assert_eq!(held.read_journal(request.job)?, saved);
                assert_eq!(fs::read(path.join(STAGE_NAME))?, b"a");
                let mut receiver = held.resume_receiver(&request, attempt.nonce).unwrap();
                assert_eq!(receiver.bitmap().missing().next(), None);
                super::require_absent(held.parent(), request.final_name)?;
                receiver.commit(&manifest, Some(confirmed), None).unwrap()
            }
            RepairExit::FailedIntentSync | RepairExit::KillAfterIntentSync => {
                assert_eq!(replay.publication, Publication::Intent);
                assert!(matches!(
                    held.confirm_push(&request, attempt.nonce),
                    Err(Error::Unknown(e)) if e.kind() == io::ErrorKind::InvalidData
                ));
                assert_eq!(held.read_journal(request.job)?, saved);
                super::require_absent(held.parent(), request.final_name)?;
                assert_eq!(fs::read(path.join(STAGE_NAME))?, b"a");
                held.commit_intent(&request, attempt.nonce, Some(confirmed))
                    .unwrap()
            }
        };
        let mut done = Vec::new();
        completion.write(&mut done, 1)?;
        confirmation::read_completion(&mut done.as_slice(), attempt, 1, digest)?;

        let published = held.read_journal(request.job)?;
        let (_, replay) = held.replay(&published, &request)?;
        assert_eq!(replay.publication, Publication::Receipt);
        assert_eq!(replay.valid_end, published.len());
        assert_eq!(replay.checkpoints.generation, generation);
        assert_eq!(replay.checkpoints.recorded, [0]);
        assert_eq!(held.query_publication(&request).unwrap(), Action::Completed);
        assert!(!path.join(STAGE_NAME).try_exists()?);
        assert_eq!(fs::read(path.join(request.final_name))?, b"a");
        Ok(())
    }

    #[test]
    fn late_conflict_preserves_intent_for_retry_after_failed_resync() -> io::Result<()> {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                checkpoint::{SourceConfirmation, batch::Attempt, publication::Error},
                journal::{self, receiver::Publication},
                reconcile::{Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_INTENT_RESYNC";
        const FAILED_SYNC: i32 = 76;
        const RIVAL: &str = "LUCIFER_TEST_CREATE_RIVAL";
        const CREATED: i32 = 77;
        const LABEL: &str = "publish-conflict";
        const FINAL: &str = "result";
        if let Ok(pid) = std::env::var(RIVAL) {
            let path = Scratch::path(LABEL, pid.parse().unwrap()).join("destination");
            File::create_new(path.join(FINAL))?.write_all(b"other")?;
            std::process::exit(CREATED);
        }
        let account = Account::current()?;
        let (scratch, anchor) = receiver_fixture(LABEL, CHILD, &account)?;
        let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        let layout = Layout::new(1).unwrap();
        let digest = *blake3::hash(b"a").as_bytes();
        let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let parent = *held.parent_id();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"bob",
            direction: Direction::Push,
            source: b"source",
            parent: &parent,
            final_name: FINAL,
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        let retry = |held: &LockedReceiverParent<'_>, nonce| {
            let proof = SourceConfirmation {
                attempt: Attempt {
                    job: request.job,
                    nonce,
                },
                manifest_id: manifest.id(),
            };
            held.commit_intent(&request, nonce, Some(proof))
        };
        if scratch.is_none() {
            super::super::staging::RESYNC_INTENT
                .set(|_| Err(io::ErrorKind::StorageFull.into()))
                .unwrap();
            assert!(matches!(
                retry(&held, 43),
                Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::StorageFull
            ));
            std::process::exit(FAILED_SYNC);
        }
        {
            let stage = StageFile::create(held.parent(), 0xab, &account)?;
            stage.file().write_all(b"a")?;
            stage.file().sync_all()?;
            let name = format!("job-{:032x}", request.job);
            let mut file = create_private_file(held.metadata(), &name, &account)?;
            file.write_all(&stage.receiver_header(&request, &canonical)?)?;
            file.write_all(&journal::encode(layout, 1, &[0])?)?;
            file.sync_all()?;
        }
        let attempt = Attempt {
            job: request.job,
            nonce: 42,
        };
        let mut receiver = held.resume_receiver(&request, attempt.nonce).unwrap();
        let path = scratch.as_ref().unwrap().0.join("destination");
        let exe = std::env::current_exe()?;
        let run_child = |role: &str| {
            Command::new(&exe)
                .arg("--exact")
                .arg(concat!(
                    "windows_volume::native::child::tests::",
                    "late_conflict_preserves_intent_for_retry_after_failed_resync"
                ))
                .env(role, std::process::id().to_string())
                .status()
        };
        assert_eq!(run_child(RIVAL)?.code(), Some(CREATED));
        let target = path.join(FINAL);
        let original = super::ntfs_identity(&File::open(&target)?)?;
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Conflict(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        drop(receiver);
        assert_eq!(super::ntfs_identity(&File::open(&target)?)?, original);
        assert_eq!(fs::read(&target)?, b"other");
        assert_eq!(fs::read(path.join(STAGE_NAME))?, b"a");
        let saved = held.read_journal(request.job)?;
        let (_, replay) = held.replay(&saved, &request)?;
        assert_eq!(replay.publication, Publication::Intent);
        assert_eq!(replay.valid_end, saved.len());
        fs::remove_file(&target)?;
        drop(held);
        assert_eq!(run_child(CHILD)?.code(), Some(FAILED_SYNC));

        let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        assert!(!path.join(request.final_name).try_exists()?);
        assert_eq!(fs::read(path.join(STAGE_NAME))?, b"a");
        assert_eq!(held.read_journal(request.job)?, saved);
        retry(&held, 44).unwrap();
        let mut receipt = saved;
        receipt.extend(b"LCR1");
        receipt.extend(blake3::hash(&receipt).as_bytes());
        assert_eq!(held.read_journal(request.job)?, receipt);
        assert!(!path.join(STAGE_NAME).try_exists()?);
        assert_eq!(fs::read(path.join(request.final_name))?, b"a");
        Ok(())
    }

    #[test]
    fn pull_retries_failed_flushes_after_exit_at_rename() -> io::Result<()> {
        recover_pull(PullInterruption::KillAfterRename)
    }

    #[test]
    fn pull_recovers_when_commit_cannot_flush_the_renamed_file() -> io::Result<()> {
        recover_pull(PullInterruption::PublicationSync)
    }

    #[test]
    fn pull_recovers_when_commit_cannot_flush_the_receipt() -> io::Result<()> {
        recover_pull(PullInterruption::ReceiptSync)
    }

    enum PullInterruption {
        ReceiptSync,
        KillAfterRename,
        PublicationSync,
    }

    fn recover_pull(interruption: PullInterruption) -> io::Result<()> {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                checkpoint::{SourceConfirmation, batch::Attempt, publication::Error},
                journal::{self, receiver::Publication},
                reconcile::{Action, Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_PULL_RENAME";
        let account = Account::current()?;
        use super::super::staging::{SYNC_PUBLICATION, SYNC_RECEIPT};
        let (label, failure) = match interruption {
            PullInterruption::KillAfterRename => ("pull-rename", None),
            PullInterruption::PublicationSync => (
                "pull-publication-sync",
                Some((
                    "pull_recovers_when_commit_cannot_flush_the_renamed_file",
                    &SYNC_PUBLICATION,
                )),
            ),
            PullInterruption::ReceiptSync => (
                "pull-receipt-sync",
                Some((
                    "pull_recovers_when_commit_cannot_flush_the_receipt",
                    &SYNC_RECEIPT,
                )),
            ),
        };
        let (scratch, anchor) = receiver_fixture(label, CHILD, &account)?;
        if let (Some(_), Some((test, _))) = (&scratch, failure) {
            let status = Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg(format!("windows_volume::native::child::tests::{test}"))
                .env(CHILD, std::process::id().to_string())
                .status()?;
            assert_eq!(status.code(), Some(76));
        } else if scratch.is_some() {
            kill_locked_receiver(
                "pull_retries_failed_flushes_after_exit_at_rename",
                CHILD,
                &anchor,
                &account,
            )?;
        }
        let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        let layout = Layout::new(1).unwrap();
        let digest = *blake3::hash(b"a").as_bytes();
        let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"bob",
            direction: Direction::Pull,
            source: b"source",
            parent: held.parent_id(),
            final_name: "result",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        let name = format!("job-{:032x}", request.job);
        if scratch.is_none() {
            {
                let stage = StageFile::create(held.parent(), 0xab, &account)?;
                stage.file().write_all(b"a")?;
                stage.file().sync_all()?;
                let mut file = create_private_file(held.metadata(), &name, &account)?;
                file.write_all(&stage.receiver_header(&request, &canonical)?)?;
                file.write_all(&journal::encode(layout, 1, &[0])?)?;
                file.sync_all()?;
            }
            let attempt = Attempt {
                job: request.job,
                nonce: 42,
            };
            let mut receiver = held.resume_receiver(&request, attempt.nonce).unwrap();
            let confirmed = SourceConfirmation {
                attempt,
                manifest_id: manifest.id(),
            };
            if let Some((_, hook)) = failure {
                use std::sync::OnceLock;
                static INJECTED: OnceLock<u64> = OnceLock::new();
                hook.set(|file| {
                    INJECTED.set(file.metadata()?.len()).unwrap();
                    Err(io::ErrorKind::StorageFull.into())
                })
                .unwrap();
                assert!(matches!(
                    receiver.commit(&manifest, Some(confirmed), None),
                    Err(Error::PublishedUncertain(e)) if e.kind() == io::ErrorKind::StorageFull
                ));
                let expected_len = if matches!(interruption, PullInterruption::ReceiptSync) {
                    drop(receiver);
                    held.read_journal(request.job)?.len() as u64
                } else {
                    1
                };
                assert_eq!(INJECTED.get(), Some(&expected_len));
                std::process::exit(76);
            }
            super::super::staging::AFTER_RENAME
                .set(wait_for_kill)
                .unwrap();
            receiver.commit(&manifest, Some(confirmed), None).unwrap();
            panic!("commit returned before the parent killed the receiver");
        }

        let fail_at = |length| {
            let injected = std::cell::Cell::new(false);
            let result = held.finish_pull_with_sync(&request, |file| {
                if file.metadata()?.len() == length {
                    injected.set(true);
                    return Err(io::ErrorKind::StorageFull.into());
                }
                file.sync_all()
            });
            assert!(injected.get());
            assert!(
                matches!(result, Err(Error::PublishedUncertain(e)) if e.kind() == io::ErrorKind::StorageFull)
            );
        };
        let path = scratch.as_ref().unwrap().0.join("destination");
        if matches!(interruption, PullInterruption::ReceiptSync) {
            let receipt = held.read_journal(request.job)?;
            let (_, replay) = held.replay(&receipt, &request)?;
            assert_eq!(replay.publication, Publication::Receipt);
            assert_eq!(replay.valid_end, receipt.len());
            fail_at(receipt.len() as u64);
            assert_eq!(held.read_journal(request.job)?, receipt);
            assert_eq!(held.finish_pull(&request).unwrap(), Action::Completed);
            assert_eq!(held.read_journal(request.job)?, receipt);
            assert_eq!(fs::read(path.join("result"))?, b"a");
            return Ok(());
        }
        assert_eq!(
            held.query_publication(&request).unwrap(),
            Action::FinishSync
        );
        let intent = held.read_journal(request.job)?;
        let (_, replay) = held.replay(&intent, &request)?;
        assert_eq!(replay.publication, Publication::Intent);
        assert_eq!(replay.valid_end, intent.len());
        let mut receipt = intent.clone();
        receipt.extend(b"LCR1");
        receipt.extend(blake3::hash(&receipt).as_bytes());
        if matches!(interruption, PullInterruption::PublicationSync) {
            assert_eq!(fs::read(path.join("result"))?, b"a");
            assert_eq!(held.finish_pull(&request).unwrap(), Action::Completed);
            assert_eq!(held.read_journal(request.job)?, receipt);
            assert_eq!(held.finish_pull(&request).unwrap(), Action::Completed);
            assert_eq!(held.read_journal(request.job)?, receipt);
            return Ok(());
        }
        fail_at(1);
        assert_eq!(held.read_journal(request.job)?, intent);
        OpenOptions::new()
            .append(true)
            .open(path.join(".lucifer").join(name))?
            .write_all(b"LCR")?;
        fail_at(intent.len() as u64);
        assert_eq!(held.read_journal(request.job)?, intent);
        fail_at(receipt.len() as u64);
        assert_eq!(held.read_journal(request.job)?, receipt);
        fail_at(receipt.len() as u64);
        assert_eq!(held.finish_pull(&request).unwrap(), Action::Completed);
        assert_eq!(held.read_journal(request.job)?, receipt);
        assert_eq!(fs::read(path.join("result"))?, b"a");
        Ok(())
    }

    #[test]
    fn receiver_header_reopens_its_stage_after_checking_the_binding() {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::reconcile::{Binding, Direction},
        };
        let scratch = Scratch::new("receiver-header");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let digest = *blake3::hash(b"staged").as_bytes();
        let canonical = manifest::encode(Layout::new(6).unwrap(), &digest, &[digest]).unwrap();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"server",
            direction: Direction::Pull,
            source: b"data",
            parent: &[1; 16],
            final_name: "final",
            manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
            expected: None,
            no_replace: true,
        };
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        stage.file().write_all(b"staged").unwrap();
        let identity = stage.identity().unwrap();
        let mut bytes = stage.receiver_header(&request, &canonical).unwrap();
        drop(stage);
        let header = bytes.len();
        bytes.extend_from_slice(b"journal records");

        let reopen = |request: &Binding| {
            StageFile::reopen_receiver(parent.as_handle(), &bytes, request, &account)
        };
        let (resumed, saved) = reopen(&request).unwrap();
        assert!(saved.binding == request);
        assert_eq!(saved.name, STAGE_NAME);
        assert_eq!(saved.identity, identity);
        assert_eq!(saved.consumed, header);
        let mut contents = Vec::new();
        resumed.file().read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"staged");

        resumed.rename_noreplace("saved").unwrap();
        let other = Binding { job: 2, ..request };
        let kind = |request| reopen(request).map(drop).unwrap_err().kind();
        assert_eq!(kind(&other), io::ErrorKind::InvalidData);
        assert_eq!(kind(&request), io::ErrorKind::NotFound);
    }

    #[test]
    fn stage_rename_preserves_both_files_on_collision() {
        let scratch = Scratch::new("collision");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        stage.file().write_all(b"verified").unwrap();
        let destination = scratch.0.join("final");
        fs::write(&destination, b"existing").unwrap();
        let destination_id = || super::file_index(&File::open(&destination).unwrap()).unwrap();
        let original = destination_id();
        let error = stage.rename_noreplace("final").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(destination_id(), original);
        assert_eq!(fs::read(destination).unwrap(), b"existing");
        assert_eq!(fs::read(scratch.0.join(STAGE_NAME)).unwrap(), b"verified");
    }

    #[test]
    fn racing_stage_renames_to_case_aliases_publish_only_one_file() {
        use std::{sync::Barrier, thread};

        let scratch = Scratch::new("rename-race");
        let account = Account::current().unwrap();
        let parents = [scratch.open(), scratch.open()];
        let names = ["final", "FINAL"];
        let bytes = [b"first".as_slice(), b"second".as_slice()];
        let [first, second] = [0, 1].map(|i| {
            let stage = StageFile::create(parents[i].as_handle(), i as u128, &account).unwrap();
            stage.file().write_all(bytes[i]).unwrap();
            stage
        });
        let ids = [&first, &second].map(|stage| super::file_index(stage.file()).unwrap());
        let start = Barrier::new(2);
        let results = thread::scope(|scope| {
            let other = scope.spawn(|| {
                start.wait();
                first.rename_noreplace(names[0])
            });
            start.wait();
            let result = second.rename_noreplace(names[1]);
            (other.join().unwrap(), result)
        });
        let (winner, loser, file, error) = match results {
            (Ok(file), Err(error)) => (0, 1, file, error),
            (Err(error), Ok(file)) => (1, 0, file, error),
            results => panic!("expected one successful rename, got {results:?}"),
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        recheck_final(parents[winner].as_handle(), names[winner], &file, &account).unwrap();
        assert_eq!(super::file_index(&file).unwrap(), ids[winner]);
        assert_eq!(
            fs::read(scratch.0.join(names[winner])).unwrap(),
            bytes[winner]
        );
        let partial = |i: usize| scratch.0.join(format!(".lucifer-partial-{i:032x}"));
        assert!(!partial(winner).try_exists().unwrap());
        let remaining = File::open(partial(loser)).unwrap();
        assert_eq!(super::file_index(&remaining).unwrap(), ids[loser]);
        assert_eq!(fs::read(partial(loser)).unwrap(), bytes[loser]);
    }

    #[test]
    fn stage_keeps_exclusive_write_and_delete_access_across_rename() {
        use std::io::Seek;

        let scratch = Scratch::new("stage");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        let partial = scratch.0.join(STAGE_NAME);
        let check_sharing = |path: &Path| {
            for access in [FILE_WRITE_DATA, DELETE] {
                let error = open_with(path, access).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
            }
            assert_eq!(fs::read(path).unwrap(), b"verified");
        };
        stage.file().write_all(b"verified").unwrap();
        stage.recheck(&account).unwrap();
        check_sharing(&partial);
        let stage_id = super::file_index(stage.file()).unwrap();
        let leaf = "完成📁.bin";
        let mut file = stage.rename_noreplace(leaf).unwrap();
        file.sync_all().unwrap();
        assert!(!partial.try_exists().unwrap());
        let destination = scratch.0.join(leaf);
        recheck_final(parent.as_handle(), leaf, &file, &account).unwrap();
        check_sharing(&destination);
        assert_eq!(
            super::file_index(&File::open(destination).unwrap()).unwrap(),
            stage_id
        );
        file.rewind().unwrap();
        let mut data = Vec::new();
        file.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"verified");
    }

    #[test]
    fn stage_cannot_move_into_another_directory() {
        let scratch = Scratch::new("stage-name");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        let error = stage.rename_noreplace(r"dir\final").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(scratch.0.join(STAGE_NAME).try_exists().unwrap());
    }

    #[test]
    fn only_recheck_shares_delete_with_the_held_file() {
        let scratch = Scratch::new("recheck");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        let file = stage.rename_noreplace("final").unwrap();
        recheck_final(parent.as_handle(), "final", &file, &account).unwrap();
        for kind in [ChildKind::File, ChildKind::Source] {
            let error =
                super::open_private_child(parent.as_handle(), "final", kind, &account).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION),
                "{kind:?}"
            );
        }
        file.sync_all().unwrap();
        drop(file);
        super::open_private_child(parent.as_handle(), "final", ChildKind::File, &account).unwrap();
    }

    #[test]
    fn recheck_final_refuses_another_file_under_the_name() {
        let scratch = Scratch::new("recheck-other");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        drop(create_private_file(parent.as_handle(), "other", &account).unwrap());
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        let file = stage.rename_noreplace("final").unwrap();
        for (name, kind) in [
            ("other", io::ErrorKind::InvalidData),
            ("FINAL", io::ErrorKind::Unsupported),
            ("missing", io::ErrorKind::NotFound),
        ] {
            let error = recheck_final(parent.as_handle(), name, &file, &account).unwrap_err();
            assert_eq!(error.kind(), kind, "{name}");
        }
        recheck_final(parent.as_handle(), "final", &file, &account).unwrap();
    }

    #[test]
    fn recheck_final_refuses_invalid_and_reserved_names() {
        let scratch = Scratch::new("recheck-names");
        let parent = scratch.open();
        let account = Account::current().unwrap();
        let stage = StageFile::create(parent.as_handle(), 0xab, &account).unwrap();
        for name in [r"dir\file.txt", ".lucifer", STAGE_NAME] {
            let error =
                recheck_final(parent.as_handle(), name, stage.file(), &account).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        stage.recheck(&account).unwrap();
    }

    #[test]
    fn batch_record_creation_preserves_private_bytes_on_collision() -> io::Result<()> {
        use crate::multifile::{CreateError, create_record};

        let scratch = Scratch::new("batch-create");
        let account = Account::current()?;
        let root = scratch.open();
        let dir = super::create_metadata_directory(root.as_handle(), &account)?;
        create_record(&dir, &account, "record", b"a\0\xff").unwrap();
        assert!(matches!(
            create_record(&dir, &account, "record", b"replacement"),
            Err(CreateError::Unpublished(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        let mut file =
            super::open_private_child(dir.as_handle(), "record", ChildKind::Source, &account)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"a\0\xff");
        Ok(())
    }

    #[test]
    fn invalid_batch_record_name_leaves_no_stage() -> io::Result<()> {
        use crate::multifile::{CreateError, create_record};

        let scratch = Scratch::new("batch-invalid");
        let account = Account::current()?;
        let root = scratch.open();
        let dir = super::create_metadata_directory(root.as_handle(), &account)?;
        for name in ["dir/record", STAGE_NAME] {
            assert!(matches!(
                create_record(&dir, &account, name, b"data"),
                Err(CreateError::Unpublished(e)) if e.kind() == io::ErrorKind::InvalidInput
            ));
        }
        let entries = fs::read_dir(scratch.0.join(super::METADATA_DIRECTORY))?;
        assert_eq!(entries.count(), 0);
        Ok(())
    }

    #[test]
    fn only_one_creator_gets_a_private_file() {
        use std::{sync::Barrier, thread};

        let scratch = Scratch::new("exclusive");
        let account = Account::current().unwrap();
        let start = Barrier::new(2);
        let create = |parent: File| {
            start.wait();
            create_private_file(parent.as_handle(), "record", &account)
        };
        let (first, second) = thread::scope(|scope| {
            let first = scratch.open();
            let second = scratch.open();
            let other = scope.spawn(|| create(first));
            (create(second), other.join().unwrap())
        });
        let (mut file, error) = match (first, second) {
            (Ok(file), Err(error)) | (Err(error), Ok(file)) => (file, error),
            results => panic!("expected one successful create, got {results:?}"),
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        file.write_all(b"original").unwrap();
        drop(file);

        let parent = scratch.open();
        let collision = create_private_file(parent.as_handle(), "RECORD", &account).unwrap_err();
        assert_eq!(collision.kind(), io::ErrorKind::AlreadyExists);
        let mut reopened =
            super::open_private_child(parent.as_handle(), "record", ChildKind::File, &account)
                .unwrap();
        let mut contents = Vec::new();
        reopened.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"original");
    }

    #[test]
    fn resume_retries_after_journal_flush_failures() -> io::Result<()> {
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                RecoveryError, journal,
                reconcile::{Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_RESUME_FLUSH";
        let account = Account::current()?;
        let (scratch, anchor) = receiver_fixture("resume-flush", CHILD, &account)?;
        let open = || LockedReceiverParent::open(anchor.as_handle(), "destination", &account);
        let held = open()?;
        let parent = *held.parent_id();
        let layout = Layout::new(1).unwrap();
        let digest = *blake3::hash(b"a").as_bytes();
        let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"bob",
            direction: Direction::Push,
            source: b"source",
            parent: &parent,
            final_name: "result",
            manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
            expected: None,
            no_replace: true,
        };

        if scratch.is_none() {
            let injected = std::cell::Cell::new(false);
            let result = held.resume_with_sync(&request, |_| {
                injected.set(true);
                Err(io::ErrorKind::StorageFull.into())
            });
            assert!(injected.get());
            assert!(
                matches!(result, Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::StorageFull)
            );
            return Ok(());
        }

        let stage = StageFile::create(held.parent(), 0xab, &account)?;
        stage.file().write_all(b"b")?;
        let mut expected = stage.receiver_header(&request, &canonical)?;
        drop(stage);
        expected.extend(journal::encode(layout, 1, &[0])?);
        let name = format!("job-{:032x}", request.job);
        let mut file = create_private_file(held.metadata(), &name, &account)?;
        file.write_all(&expected)?;
        file.write_all(b"LCS")?;
        drop(file);
        drop(held);

        let fail_flush = || -> io::Result<()> {
            let status = Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg("windows_volume::native::child::tests::resume_retries_after_journal_flush_failures")
                .env(CHILD, std::process::id().to_string())
                .status()?;
            assert!(status.success());
            Ok(())
        };
        fail_flush()?;
        assert_eq!(open()?.read_journal(request.job)?, expected);
        expected.extend(b"LCS1");
        expected.extend(2u64.to_be_bytes());
        expected.push(0);
        expected.extend(blake3::hash(&expected).as_bytes());
        fail_flush()?;
        let held = open()?;
        assert_eq!(held.read_journal(request.job)?, expected);
        let (_stage, map, generation) = held.resume_staging(&request).unwrap();
        assert_eq!(generation, 3);
        assert_eq!(map.missing().collect::<Vec<_>>(), [0]);
        let saved = held.read_journal(request.job)?;
        let (_, replay) = held.replay(&saved, &request)?;
        assert_eq!(replay.valid_end, saved.len());
        assert_eq!(replay.checkpoints.generation, 3);
        assert!(replay.checkpoints.recorded.is_empty());
        Ok(())
    }

    #[test]
    fn repaired_batch_requires_both_flushes_before_ack() -> io::Result<()> {
        use super::super::staging::Flush;
        use crate::recovery::checkpoint::Coordinator;
        use crate::{
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                checkpoint::batch::{Attempt, Error},
                journal::{self, receiver::Publication},
                reconcile::{Binding, Direction},
            },
            windows_volume::LockedReceiverParent,
        };

        const CHILD: &str = "LUCIFER_TEST_BATCH_FLUSH";
        const POINT: &str = "LUCIFER_TEST_BATCH_POINT";
        let account = Account::current()?;
        for (point, failure, generation, recorded) in [
            ("data", Flush::Data, 2, &[][..]),
            ("journal", Flush::Journal, 3, &[0][..]),
        ] {
            if std::env::var_os(CHILD).is_some() && std::env::var(POINT).unwrap() != point {
                continue;
            }
            let (scratch, anchor) = receiver_fixture(&format!("batch-{point}"), CHILD, &account)?;
            let open = || LockedReceiverParent::open(anchor.as_handle(), "destination", &account);
            let held = open()?;
            let parent = *held.parent_id();
            let layout = Layout::new(1).unwrap();
            let digest = *blake3::hash(b"a").as_bytes();
            let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
            let manifest = Manifest::parse(&canonical, None).unwrap();
            let request = Binding {
                job: 1,
                initiator: b"alice",
                agent: b"bob",
                direction: Direction::Push,
                source: b"source",
                parent: &parent,
                final_name: "result",
                manifest_id: manifest.id(),
                expected: None,
                no_replace: true,
            };
            if scratch.is_none() {
                let attempt = Attempt {
                    job: request.job,
                    nonce: 42,
                };
                let calls = std::sync::Mutex::new(Vec::new());
                let before_sync = |step| {
                    calls.lock().unwrap().push(step);
                    if step == failure {
                        return Err(io::ErrorKind::StorageFull.into());
                    }
                    Ok(())
                };
                let (mut store, map, generation) =
                    held.resume_with_sync(&request, File::sync_all).unwrap();
                store.before_checkpoint_sync = Some(&before_sync);
                let mut receiver = Coordinator::new(store, map, generation, attempt.nonce);
                let mut batch = receiver.batch(&manifest).unwrap();
                let assignment = batch.request(attempt, 0).unwrap();
                batch.receive(assignment, b"a").unwrap();
                assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::StorageFull));
                let expected = match failure {
                    Flush::Data => &[Flush::Data][..],
                    Flush::Journal => &[Flush::Data, Flush::Journal][..],
                };
                assert_eq!(*calls.lock().unwrap(), expected);
                assert_eq!(receiver.bitmap().missing().next(), Some(0));
                assert!(matches!(receiver.batch(&manifest), Err(Error::Inactive)));
                return Ok(());
            }

            {
                let stage = StageFile::create(held.parent(), 0xab, &account)?;
                stage.file().write_all(b"b")?;
                stage.file().sync_all()?;
                let name = format!("job-{:032x}", request.job);
                let mut file = create_private_file(held.metadata(), &name, &account)?;
                file.write_all(&stage.receiver_header(&request, &canonical)?)?;
                file.write_all(&journal::encode(layout, 1, &[0])?)?;
                file.sync_all()?;
            }
            drop(held);

            let status = Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg("windows_volume::native::child::tests::repaired_batch_requires_both_flushes_before_ack")
                .env(CHILD, std::process::id().to_string())
                .env(POINT, point)
                .status()?;
            assert!(status.success());
            let held = open()?;
            super::require_absent(held.parent(), request.final_name)?;
            let saved = held.read_journal(request.job)?;
            let (_, replay) = held.replay(&saved, &request)?;
            assert_eq!(replay.valid_end, saved.len());
            assert_eq!(replay.publication, Publication::Staging);
            assert_eq!(replay.checkpoints.generation, generation);
            assert_eq!(replay.checkpoints.recorded, recorded);
            let receiver = held.resume_receiver(&request, 43).unwrap();
            assert_eq!(
                receiver.bitmap().missing().next(),
                (failure == Flush::Data).then_some(0)
            );
        }
        Ok(())
    }

    #[test]
    fn job_locks_exclude_only_the_same_request_until_drop() {
        use super::super::ProfilePath;

        let scratch = Scratch::new("job-lock");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let open = || {
            ProfilePath::open_path(path)
                .unwrap()
                .open_index(&account)
                .unwrap()
        };
        let first = open();
        let second = open();
        assert!(
            matches!(first.lock_job(&account, b""), Err(e) if e.kind() == io::ErrorKind::InvalidInput)
        );
        assert!(first.lock_job(&account, b"push").unwrap().is_none());
        for request in [b"push", b"pull"] {
            let name = format!("job-{}", blake3::hash(request));
            create_private_file(first.index_directory(), &name, &account)
                .unwrap()
                .write_all(b"id")
                .unwrap();
        }
        let mut held = first.lock_job(&account, b"push").unwrap().unwrap();
        assert!(
            matches!(second.lock_job(&account, b"push"), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        let _other = second.lock_job(&account, b"pull").unwrap().unwrap();
        let mut id = [0; 2];
        held.io().unwrap().read_exact(&mut id).unwrap();
        assert_eq!(&id, b"id");
        held.io().unwrap().write_all(b"plan").unwrap();
        held.sync_all().unwrap();
        drop(held);
        let mut reopened = second.lock_job(&account, b"push").unwrap().unwrap();
        let mut bytes = Vec::new();
        reopened.io().unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"idplan");
        drop(reopened);

        let job = path
            .join(".xfer")
            .join(format!("job-{}", blake3::hash(b"push")));
        fs::hard_link(job, path.join("alias")).unwrap();
        assert!(
            matches!(first.lock_job(&account, b"push"), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn open_or_create_job_keeps_one_id_per_request_and_one_holder() {
        use super::super::ProfilePath;
        use crate::job_format::record;
        use std::{sync::Barrier, thread};

        let scratch = Scratch::new("job-create");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let open = || {
            ProfilePath::open_path(path)
                .unwrap()
                .open_index(&account)
                .unwrap()
        };
        let chains = [open(), open()];
        let job = |request: &[u8]| {
            path.join(".xfer")
                .join(format!("job-{}", blake3::hash(request)))
        };
        let busy = |chain: usize| {
            matches!(chains[chain].open_or_create_job(&account, b"push"),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        };
        assert!(
            matches!(chains[0].open_or_create_job(&account, b""), Err(e) if e.kind() == io::ErrorKind::InvalidInput)
        );

        let start = Barrier::new(2);
        let results = thread::scope(|scope| {
            let other = scope.spawn(|| {
                start.wait();
                chains[0].open_or_create_job(&account, b"push")
            });
            start.wait();
            let result = chains[1].open_or_create_job(&account, b"push");
            (other.join().unwrap(), result)
        });
        let (winner, (mut created, id), error) = match results {
            (Ok(created), Err(error)) => (0, created, error),
            (Err(error), Ok(created)) => (1, created, error),
            (first, second) => panic!(
                "expected one creator, got {:?} and {:?}",
                first.err(),
                second.err()
            ),
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        created.io().unwrap().write_all(b"plan").unwrap();
        created.sync_all().unwrap();
        assert!(busy(0) && busy(1));
        let (pull, pull_id) = chains[winner]
            .open_or_create_job(&account, b"pull")
            .unwrap();
        assert_ne!(pull_id, id);
        drop((created, pull));
        let saved = [record(id.to_be_bytes(), b"push"), b"plan".to_vec()].concat();
        assert_eq!(fs::read(job(b"push")).unwrap(), saved);
        assert_eq!(
            fs::read(job(b"pull")).unwrap(),
            record(pull_id.to_be_bytes(), b"pull")
        );

        let (mut reopened, same) = chains[1 - winner]
            .open_or_create_job(&account, b"push")
            .unwrap();
        assert_eq!(same, id);
        let mut plan = Vec::new();
        reopened.io().unwrap().read_to_end(&mut plan).unwrap();
        assert_eq!(plan, b"plan");
        assert!(busy(winner));
        drop(reopened);

        let name = format!("job-{}", blake3::hash(b"other"));
        let mismatched = record([7; 16], b"push");
        create_private_file(chains[0].index_directory(), &name, &account)
            .unwrap()
            .write_all(&mismatched)
            .unwrap();
        assert!(
            matches!(chains[0].open_or_create_job(&account, b"other"), Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
        assert_eq!(fs::read(job(b"other")).unwrap(), mismatched);
        assert_eq!(fs::read(job(b"push")).unwrap(), saved);
    }

    #[test]
    fn open_pending_job_reads_saved_state_and_keeps_damaged_jobs() {
        use super::super::ProfilePath;
        use crate::{
            job_format::JobState,
            layout::Layout,
            manifest::{self, Manifest},
            recovery::{
                journal::header,
                reconcile::{Binding, Direction},
            },
        };

        let scratch = Scratch::new("job-pending");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let file = path
            .join(".xfer")
            .join(format!("job-{}", blake3::hash(b"push")));

        let open = || chain.open_pending_job(&account, b"push").unwrap();
        let job = open();
        let id = job.job();
        assert!(matches!(job.state(), JobState::Requested));
        let encoded = manifest::encode(Layout::new(3).unwrap(), &[7; 32], &[[7; 32]]).unwrap();
        let binding = Binding {
            job: id,
            initiator: b"alice",
            agent: b"server",
            direction: Direction::Push,
            source: b"data",
            parent: b"private",
            final_name: "file",
            manifest_id: Manifest::parse(&encoded, None).unwrap().id(),
            expected: None,
            no_replace: true,
        };
        let plan = header::encode(&binding, &encoded).unwrap();
        assert!(matches!(job.record_start(), Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        drop(open().save_plan(&binding, &encoded).unwrap());

        let job = open();
        assert_eq!(job.job(), id);
        assert!(matches!(job.state(), JobState::Planned(saved) if saved == &plan));
        let transfer = job.new_attempt().unwrap();
        assert_eq!(transfer.job, id);
        let started = job.record_start().unwrap();
        assert!(
            matches!(chain.lock_job(&account, b"push"), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(started);

        let job = open();
        assert_eq!(job.job(), id);
        assert!(matches!(job.state(), JobState::Started(saved) if saved == &plan));
        let query = job.new_attempt().unwrap();
        assert_eq!(query.job, id);
        assert_ne!(query.nonce, transfer.nonce);
        let retry = job.save_plan(&binding, &encoded).unwrap();
        assert!(matches!(retry.record_start(), Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        assert!(matches!(open().state(), JobState::Started(saved) if saved == &plan));

        let mut damaged = fs::read(&file).unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&file, &damaged).unwrap();
        assert!(
            matches!(chain.open_pending_job(&account, b"push"), Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
        assert_eq!(fs::read(&file).unwrap(), damaged);
        drop(chain.lock_job(&account, b"push").unwrap().unwrap());
    }

    #[test]
    fn open_push_routes_retries_without_the_source_and_checks_started_plans() {
        use super::super::{OpenPushError, ProfilePath};
        use crate::{
            chunk,
            job_format::{JobState, Retry, WindowsPushSource},
            layout::Layout,
            manifest::{self, Manifest},
            push_binding::Principals,
            recovery::checkpoint::{batch::Request, confirmation},
            recovery::reconcile::{Binding, Direction},
        };

        let scratch = Scratch::new("job-push");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let source = WindowsPushSource::resolve(r".\missing".as_ref(), path.as_os_str()).unwrap();
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let open = |remote: &str, principals: Principals<'_>| {
            chain.open_push(&account, &source, "host", remote, None, principals)
        };

        let existing =
            |expected| chain.existing_push_retry(&account, &source, "host", "in/file", expected);
        let request = source.request("host", "in/file");
        assert_eq!(existing(None).unwrap(), None);
        assert!(chain.lock_job(&account, &request).unwrap().is_none());

        let (job, retry) = open("in/file", principals).unwrap();
        let id = job.job();
        assert_eq!(retry, Retry::Transfer);
        assert!(matches!(job.state(), JobState::Requested));
        let digest = *blake3::hash(b"old").as_bytes();
        let layout = Layout::new(3).unwrap();
        let encoded = manifest::encode(layout, &digest, &[digest]).unwrap();
        let source_id = source.source_id();
        let binding = Binding {
            job: id,
            initiator: principals.initiator,
            agent: principals.agent,
            direction: Direction::Push,
            source: &source_id,
            parent: &[7; 16],
            final_name: "file",
            manifest_id: Manifest::parse(&encoded, None).unwrap().id(),
            expected: None,
            no_replace: true,
        };
        drop(job.save_plan(&binding, &encoded).unwrap());
        assert_eq!(existing(None).unwrap(), Some(Retry::Transfer));
        let add_hash = || {
            chain.open_push(
                &account,
                &source,
                "host",
                "in/file",
                Some([7; 32]),
                principals,
            )
        };
        assert!(matches!(
            add_hash(),
            Err(OpenPushError::HashConflict { started: false })
        ));
        let (job, retry) = open("in/file", principals).unwrap();
        assert_eq!(retry, Retry::Transfer);
        assert!(matches!(
            job.started_push(&source, "host", principals, "in/file", None),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput
        ));
        drop(job.record_start().unwrap());
        assert_eq!(existing(None).unwrap(), Some(Retry::Query));
        assert!(matches!(
            existing(Some([7; 32])),
            Err(OpenPushError::HashConflict { started: true })
        ));
        assert!(matches!(
            add_hash(),
            Err(OpenPushError::HashConflict { started: true })
        ));

        let (job, retry) = open("in/file", principals).unwrap();
        assert_eq!((job.job(), retry), (id, Retry::Query));
        assert!(
            matches!(chain.lock_job(&account, &request), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(matches!(
            job.started_push(&source, "host", principals, "out/file", None),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput
        ));
        drop(job);

        use crate::{control::progress::Transfer, ssh::run_with_attempt};
        for mode in ["stall", "push-inner-mixed"] {
            let (job, retry) = open("in/file", principals).unwrap();
            assert_eq!((job.job(), retry), (id, Retry::Query));
            let query = job
                .started_push(&source, "host", principals, "in/file", None)
                .unwrap();
            let result = run_with_attempt(
                mode,
                Transfer::Push,
                query.attempt(),
                |mut input, mut output| {
                    Ok::<_, io::Error>(query.query_over_stdio(&mut input, &mut output))
                },
            );
            if mode == "stall" {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            } else {
                let (reply, shutdown) = result.unwrap();
                shutdown.unwrap();
                assert!(crate::control::is_unsupported_hello(&reply.unwrap_err()));
            }
        }

        let (job, retry) = open("in/file", principals).unwrap();
        assert_eq!((job.job(), retry), (id, Retry::Query));
        use crate::recovery::checkpoint::confirmation::QueryResult::{Receipt, Staging};
        let peer = |reply, send_done| {
            let query = job
                .started_push(&source, "host", principals, "in/file", None)
                .unwrap();
            let attempt = query.attempt();
            assert_eq!(attempt.job, id);
            let mut replies = b"\0\0\0\x06XFER\x02\x05".to_vec();
            let frame = |replies: &mut Vec<u8>, number: u64, payload: Vec<u8>| {
                replies.extend((40 + payload.len() as u32).to_be_bytes());
                replies.extend(id.to_be_bytes());
                replies.extend(attempt.nonce.to_be_bytes());
                replies.extend(number.to_be_bytes());
                replies.extend(payload);
            };
            frame(&mut replies, 1, vec![0]);
            frame(&mut replies, 1, [b"PRNT".as_slice(), &[7; 16]].concat());
            let request = Request {
                attempt,
                number: 1,
                index: 0,
            };
            match reply {
                Some(Staging) => {
                    for number in [3, 4] {
                        frame(
                            &mut replies,
                            number,
                            [b"STAG".as_slice(), &binding.manifest_id].concat(),
                        );
                    }
                    chunk::request(&mut replies, request).unwrap();
                    chunk::finish(&mut replies, attempt, 1).unwrap();
                    if send_done {
                        frame(&mut replies, 5, [b"DONE".as_slice(), &digest].concat());
                    }
                }
                Some(Receipt) => frame(&mut replies, 3, [b"DONE".as_slice(), &digest].concat()),
                None => {}
            }

            (query, replies, request)
        };
        let resume = |reply| {
            let staged = reply == Some(Staging);
            let (query, replies, request) = peer(reply, true);
            let attempt = query.attempt();
            let mut sent = Vec::new();
            let mut input = replies.as_slice();
            let mut announced = 0;
            let result = query.resume_over_stdio(&mut input, &mut sent, || announced += 1);
            assert_eq!(announced, usize::from(staged));
            assert_eq!(&sent[54..62], b"\x03in/file");
            if staged && result.is_ok() {
                assert!(input.is_empty());
                let source_frame = &sent[62..];
                let source_len = u32::from_be_bytes(source_frame[..4].try_into().unwrap()) as usize;
                let mut frames = &source_frame[4 + source_len..];
                assert_eq!(
                    manifest::wire::read(&mut frames, attempt, 2, None).unwrap(),
                    encoded
                );
                confirmation::read_start(&mut frames, attempt, 4, binding.manifest_id).unwrap();
                assert_eq!(
                    chunk::read_reply(&mut frames, request, layout).unwrap(),
                    b"old"
                );
                confirmation::read(&mut frames, attempt, 5, binding.manifest_id).unwrap();
                assert!(frames.is_empty());
            }
            result
        };
        assert!(matches!(
            resume(None),
            Err(crate::sender::windows::StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        use crate::ssh::PushFailure;
        let (query, replies, _) = peer(None, false);
        assert!(matches!(
            query.resume_for_ssh(&mut replies.as_slice(), &mut io::sink(), || panic!(
                "staged without a reply"
            )),
            Err(PushFailure::Recovery(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        let (query, mut replies, _) = peer(None, false);
        let attempt = query.attempt();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        confirmation::write_staging(&mut replies, attempt, 3, &manifest).unwrap();
        let mut sent = Vec::new();
        assert!(matches!(
            query.resume_for_ssh(&mut replies.as_slice(), &mut sent, || panic!(
                "staged before STAG 4"
            )),
            Err(PushFailure::Recovery(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        let mut start = Vec::new();
        confirmation::write_start(&mut start, attempt, 4, binding.manifest_id).unwrap();
        assert!(sent.ends_with(&start));
        resume(Some(Receipt)).unwrap();
        fs::write(path.join("missing"), b"new").unwrap();
        assert!(matches!(
            resume(Some(Staging)),
            Err(crate::sender::windows::StdioError::Source(
                crate::sender::SourceError::Changed
            ))
        ));
        fs::write(path.join("missing"), b"old").unwrap();
        let (query, replies, _) = peer(Some(Staging), false);
        let mut announced = 0;
        assert!(matches!(
            query.resume_for_ssh(&mut replies.as_slice(), &mut io::sink(), || announced += 1),
            Err(PushFailure::Transfer(crate::sender::StdioError::OutcomeUnknown(e)))
                if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert_eq!(announced, 1);
        resume(Some(Staging)).unwrap();
        drop(job);

        let changed = Principals {
            initiator: b"mallory",
            agent: b"server",
        };
        assert!(matches!(
            open("in/file", changed),
            Err(OpenPushError::SavedPushMismatch)
        ));
        drop(chain.lock_job(&account, &request).unwrap().unwrap());

        let (other, retry) = open("out/file", principals).unwrap();
        assert_eq!(retry, Retry::Transfer);
        assert_ne!(other.job(), id);
        assert!(matches!(other.state(), JobState::Requested));
    }

    #[test]
    fn open_pull_locks_equivalent_destinations_and_routes_started_jobs_to_query() {
        use super::super::{
            OpenPullError, ProfilePath, PullDestinationChain, RecoverPullError, RecoveredPull,
            ResumePullError, StartedPull,
        };
        use crate::{
            chunk,
            job_format::{JobState, Retry, WindowsPullDestination},
            layout::Layout,
            manifest::{self, Digest, Manifest, wire},
            push_binding::Principals,
            recovery::{
                checkpoint::{
                    SourceConfirmation, batch::Request, confirmation, publication::Error,
                },
                readback,
                reconcile::{Action, Binding, Direction},
            },
        };

        let account = Account::current().unwrap();
        let (scratch, _) = new_receiver_fixture("job-pull", &account).unwrap();
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let relative =
            WindowsPullDestination::resolve(r".\destination\file".as_ref(), path.as_os_str())
                .unwrap();
        let absolute = WindowsPullDestination::resolve(
            path.join("destination/file").as_os_str(),
            r"Z:\".as_ref(),
        )
        .unwrap();
        assert_eq!(relative.path(), absolute.path());
        let digest = *blake3::hash(b"abc").as_bytes();
        let hash = Some(digest);
        let open = |destination: &WindowsPullDestination, expected: Option<Digest>| {
            chain.open_pull(&account, destination, "host", "out/file", expected)
        };

        let (job, retry) = open(&relative, hash).unwrap();
        let id = job.job();
        assert_eq!(retry, Retry::Transfer);
        assert!(matches!(job.state(), JobState::Requested));
        assert!(
            matches!(open(&absolute, hash), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        let encoded = manifest::encode(Layout::new(3).unwrap(), &digest, &[digest]).unwrap();
        let destination = PullDestinationChain::open(&absolute).unwrap();
        let held = destination.lock(&account).unwrap();
        let parent = *held.parent_id();
        let binding = Binding {
            job: id,
            initiator: b"alice",
            agent: b"server",
            direction: Direction::Pull,
            source: b"out/file",
            parent: &parent,
            final_name: "file",
            manifest_id: Manifest::parse(&encoded, None).unwrap().id(),
            expected: hash,
            no_replace: true,
        };
        drop(job.save_plan(&binding, &encoded).unwrap());
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        assert!(matches!(
            open(&absolute, None),
            Err(OpenPullError::HashConflict { started: false })
        ));
        let (planned, retry) = open(&relative, hash).unwrap();
        assert_eq!((planned.job(), retry), (id, Retry::Transfer));
        assert!(matches!(
            planned.query_started_pull(&relative, "host", principals, "out/file", hash),
            Err(readback::Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        let started = planned.record_start().unwrap();
        drop(held);
        assert_eq!(
            started
                .classify_started_pull(&relative, "host", principals, "out/file", hash)
                .unwrap(),
            StartedPull::NoJournal
        );
        assert!(matches!(
            started.resume_started_pull(&relative, "host", principals, "out/file", hash),
            Err(ResumePullError::NotStaging(StartedPull::NoJournal))
        ));
        assert!(matches!(
            started.recover_started_pull(&relative, "host", principals, "out/file", hash),
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::NoJournal
            )))
        ));
        let final_path = path.join("destination/file");
        fs::write(&final_path, b"abc").unwrap();
        assert_eq!(
            started
                .classify_started_pull(&absolute, "host", principals, "out/file", hash)
                .unwrap(),
            StartedPull::Publication(Action::Unknown)
        );
        assert!(matches!(
            started.recover_started_pull(&absolute, "host", principals, "out/file", hash),
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::Unknown)
            )))
        ));
        fs::remove_file(&final_path).unwrap();
        let held = destination.lock(&account).unwrap();
        drop(held.create_receiver(&binding, &encoded, 42).unwrap());
        drop(started);
        drop(held);

        let (job, retry) = open(&absolute, hash).unwrap();
        assert_eq!((job.job(), retry), (id, Retry::Query));
        assert!(matches!(job.state(), JobState::Started(_)));
        assert!(
            matches!(open(&relative, hash), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        let changed = Principals {
            agent: b"other",
            ..principals
        };
        assert!(matches!(
            job.query_started_pull(&absolute, "host", changed, "out/file", hash),
            Err(readback::Error::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert!(matches!(
            job.query_started_pull(&absolute, "other", principals, "out/file", hash),
            Err(readback::Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert_eq!(
            job.query_started_pull(&relative, "host", principals, "out/file", hash)
                .unwrap(),
            Action::Unknown
        );
        let classify = |who| job.classify_started_pull(&relative, "host", who, "out/file", hash);
        assert_eq!(classify(principals).unwrap(), StartedPull::Staging);
        assert!(matches!(
            classify(changed),
            Err(readback::Error::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        let held = destination.lock(&account).unwrap();
        let bytes = held.read_journal(id).unwrap();
        let name = super::stage_record::decode(&bytes).unwrap().name;
        let stage = path.join("destination").join(name);
        let saved = path.join("destination/saved");
        let other = path.join("destination/other");
        drop(create_private_file(held.parent(), "other", &account).unwrap());
        drop(held);
        fs::rename(&stage, &saved).unwrap();
        fs::rename(&other, &stage).unwrap();
        assert_eq!(
            classify(principals).unwrap(),
            StartedPull::Publication(Action::Unknown)
        );
        fs::remove_file(&stage).unwrap();
        fs::rename(&saved, &stage).unwrap();
        let moved = path.join("moved");
        fs::rename(path.join("destination"), &moved).unwrap();
        assert!(matches!(
            classify(principals),
            Err(readback::Error::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        fs::rename(&moved, path.join("destination")).unwrap();
        assert_eq!(classify(principals).unwrap(), StartedPull::Staging);
        let resume = job
            .resume_started_pull(&relative, "host", principals, "out/file", hash)
            .unwrap();
        fs::write(&final_path, b"abc").unwrap();
        let mut output = Vec::new();
        assert!(matches!(
            resume.receive_over_stdio(&mut &[][..], &mut output),
            Err(ResumePullError::NotStaging(StartedPull::Publication(
                Action::Unknown
            )))
        ));
        assert!(output.is_empty());
        assert_eq!(fs::read(&final_path).unwrap(), b"abc");
        assert_eq!(
            classify(principals).unwrap(),
            StartedPull::Publication(Action::Unknown)
        );
        fs::remove_file(&final_path).unwrap();
        assert_eq!(classify(principals).unwrap(), StartedPull::Staging);
        drop(job);
        for expected in [Some([8; 32]), None] {
            assert!(matches!(
                open(&relative, expected),
                Err(OpenPullError::HashConflict { started: true })
            ));
        }
        let (job, retry) = open(&relative, hash).unwrap();
        assert_eq!((job.job(), retry), (id, Retry::Query));
        let journal = path
            .join("destination/.lucifer")
            .join(format!("job-{id:032x}"));
        let staged = fs::read(&journal).unwrap();
        let handshake = |nonce: u128| {
            let hello = b"\0\0\0\x06XFER\x01\x03";
            let mut identity = id.to_be_bytes().to_vec();
            identity.extend(nonce.to_be_bytes());
            identity.extend(1u64.to_be_bytes());
            let request = [
                hello.as_slice(),
                &49u32.to_be_bytes(),
                &identity,
                b"\x02out/file",
            ]
            .concat();
            let reply = [hello.as_slice(), &41u32.to_be_bytes(), &identity, &[0]].concat();
            (request, reply)
        };
        let resume = job
            .resume_started_pull(&relative, "host", principals, "out/file", hash)
            .unwrap();
        let nonce = resume.attempt().nonce;
        let (request, _) = handshake(nonce);
        let (_, stale) = handshake(nonce ^ 1);
        let mut output = Vec::new();
        assert!(matches!(
            resume.transfer_over_stdio(&mut stale.as_slice(), &mut output),
            Err(ResumePullError::Handshake(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert_eq!(output, request);
        assert_eq!(fs::read(&journal).unwrap(), staged);

        let resume = job
            .resume_started_pull(&relative, "host", principals, "out/file", hash)
            .unwrap();
        let attempt = resume.attempt();
        assert_eq!(attempt.job, id);
        let other = *blake3::hash(b"abd").as_bytes();
        let replaced = manifest::encode(Layout::new(3).unwrap(), &other, &[other]).unwrap();
        let replaced = Manifest::parse(&replaced, None).unwrap();
        let mut replies = Vec::new();
        wire::write(&mut replies, attempt, 2, &replaced).unwrap();
        output.clear();
        assert!(matches!(
            resume.receive_over_stdio(&mut replies.as_slice(), &mut output),
            Err(ResumePullError::SourceChanged)
        ));
        assert!(output.is_empty());
        assert_eq!(fs::read(&journal).unwrap(), staged);

        let recover = || job.recover_started_pull(&absolute, "host", principals, "out/file", hash);
        let RecoveredPull::Resume(resume) = recover().unwrap() else {
            panic!("staging job should resume");
        };
        assert_eq!(resume.saved_job_and_digest().unwrap(), (id, digest));
        let attempt = resume.attempt();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut sent = Vec::new();
        chunk::request(
            &mut sent,
            Request {
                attempt,
                number: 1,
                index: 0,
            },
        )
        .unwrap();
        let (request, mut replies) = handshake(attempt.nonce);
        wire::write(&mut replies, attempt, 2, &manifest).unwrap();
        replies.extend([&sent[4..], &3u32.to_be_bytes(), b"abc"].concat());
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        confirmation::write(&mut replies, 3, confirmed).unwrap();
        chunk::finish(&mut sent, attempt, 1).unwrap();
        let mut input = replies.as_slice();
        output.clear();
        resume.transfer_over_stdio(&mut input, &mut output).unwrap();
        assert!(input.is_empty());
        let body = output.strip_prefix(request.as_slice()).unwrap();
        let mut done = body.strip_prefix(sent.as_slice()).unwrap();
        confirmation::read_completion(&mut done, attempt, 3, digest).unwrap();
        assert!(done.is_empty());
        assert_eq!(fs::read(&final_path).unwrap(), b"abc");
        assert_eq!(
            job.query_started_pull(&absolute, "host", principals, "out/file", hash)
                .unwrap(),
            Action::Completed
        );
        let receipt = fs::read(&journal).unwrap();
        let finish_receipt = || {
            job.finish_started_pull(&relative, "host", principals, "out/file", hash)
                .unwrap()
        };
        let check_mismatch = |expected: Action| {
            assert_eq!(finish_receipt(), expected);
            let Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(actual),
            ))) = recover()
            else {
                panic!("a receipt mismatch must stop recovery");
            };
            assert_eq!(actual, expected);
            assert_eq!(fs::read(&journal).unwrap(), receipt);
        };
        for changed in [b"abd".as_slice(), b"ab", b"abcd"] {
            fs::write(&final_path, changed).unwrap();
            check_mismatch(Action::ReceiptIntegrityMismatch);
            assert_eq!(fs::read(&final_path).unwrap(), changed);
        }
        fs::write(&final_path, b"abc").unwrap();
        fs::rename(&final_path, &saved).unwrap();
        let held = destination.lock(&account).unwrap();
        drop(create_private_file(held.parent(), "file", &account).unwrap());
        drop(held);
        fs::write(&final_path, b"abc").unwrap();
        check_mismatch(Action::ReceiptIdentityMismatch);
        fs::remove_file(&final_path).unwrap();
        fs::rename(&saved, &final_path).unwrap();
        let intent = receipt.len() - (4 + 32);
        assert_eq!(&receipt[intent..intent + 4], b"LCR1");
        fs::OpenOptions::new()
            .write(true)
            .open(&journal)
            .unwrap()
            .set_len(intent as u64)
            .unwrap();
        assert_eq!(
            job.query_started_pull(&absolute, "host", principals, "out/file", hash)
                .unwrap(),
            Action::FinishSync
        );
        fs::write(&final_path, b"abd").unwrap();
        assert!(matches!(
            recover(),
            Err(RecoverPullError::Resume(ResumePullError::Classify(
                readback::Error::Digest
            )))
        ));
        assert!(matches!(
            job.finish_started_pull(&relative, "host", principals, "out/file", hash),
            Err(Error::Verification(readback::Error::Digest))
        ));
        assert_eq!(fs::read(&journal).unwrap(), receipt[..intent]);
        fs::write(&final_path, b"abc").unwrap();
        fs::rename(&final_path, &stage).unwrap();
        assert!(matches!(
            recover(),
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::ReverifyStage)
            )))
        ));
        let held = destination.lock(&account).unwrap();
        drop(create_private_file(held.parent(), "file", &account).unwrap());
        drop(held);
        assert!(matches!(
            recover(),
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::Conflict)
            )))
        ));
        fs::remove_file(&final_path).unwrap();
        fs::rename(&stage, &final_path).unwrap();
        let finish = |who| job.finish_started_pull(&relative, "host", who, "out/file", hash);
        let held = destination.lock(&account).unwrap();
        assert!(
            matches!(finish(principals), Err(Error::Unknown(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(held);
        assert!(
            matches!(finish(changed), Err(Error::Unknown(e)) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(matches!(
            job.finish_started_pull(&relative, "other", principals, "out/file", hash),
            Err(Error::Unknown(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert_eq!(fs::read(&journal).unwrap(), &receipt[..intent]);
        for _ in 0..2 {
            let RecoveredPull::Completed { job, digest: saved } = recover().unwrap() else {
                panic!("published job should complete");
            };
            assert_eq!((job, saved), (id, digest));
            assert_eq!(fs::read(&journal).unwrap(), receipt);
            assert_eq!(finish(principals).unwrap(), Action::Completed);
            assert_eq!(fs::read(&journal).unwrap(), receipt);
        }
        let classify =
            || job.classify_started_pull(&absolute, "host", principals, "out/file", hash);
        assert_eq!(
            classify().unwrap(),
            StartedPull::Publication(Action::Completed)
        );
        let expired = std::time::SystemTime::now() - std::time::Duration::from_secs(8 * 24 * 3600);
        fs::OpenOptions::new()
            .write(true)
            .open(&journal)
            .unwrap()
            .set_modified(expired)
            .unwrap();
        assert_eq!(
            classify().unwrap(),
            StartedPull::Publication(Action::Unknown)
        );
        assert!(matches!(
            recover(),
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::Unknown)
            )))
        ));
        assert_eq!(fs::read(&journal).unwrap(), receipt);
    }

    #[test]
    fn pull_destination_chain_locks_the_nested_parent_until_drop() -> io::Result<()> {
        use crate::{
            job_format::WindowsPullDestination,
            windows_volume::{LockedReceiverParent, PullDestinationChain},
        };

        fn blocked<T>(result: io::Result<T>) -> bool {
            matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        }

        let account = Account::current()?;
        let (scratch, anchor) = new_receiver_fixture("pull-chain", &account)?;
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let resolve =
            |local: &Path| WindowsPullDestination::resolve(local.as_os_str(), r"Z:\".as_ref());
        let root_level = resolve(&path.ancestors().last().unwrap().join("result"))?;
        assert!(matches!(
            PullDestinationChain::open(&root_level),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput
        ));

        let chain =
            PullDestinationChain::open(&resolve(&path.join("destination").join("result"))?)?;
        assert_eq!(chain.leaf(), "result");
        let metadata = path.join("destination").join(".lucifer");
        fs::remove_file(metadata.join("lock"))?;
        fs::remove_dir(&metadata)?;
        assert!(matches!(chain.lock(&account), Err(e) if e.kind() == io::ErrorKind::NotFound));
        assert!(!metadata.try_exists()?);
        let held = chain.lock_for_new_pull(&account)?;
        let parent = *held.parent_id();
        assert!(blocked(chain.lock(&account)));
        assert!(blocked(LockedReceiverParent::open(
            anchor.as_handle(),
            "destination",
            &account
        )));
        drop(held);

        let direct = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        assert_eq!(direct.parent_id(), &parent);
        assert!(blocked(chain.lock(&account)));
        drop(direct);
        assert_eq!(chain.lock(&account)?.parent_id(), &parent);
        assert!(!path.join("destination").join("result").try_exists()?);
        Ok(())
    }

    #[test]
    fn interrupted_push_keeps_the_lock_and_reopens_for_query() {
        use super::super::{PlanPushError, ProfilePath, TransferPushError};
        use crate::sender::{Error::Transport, SourceError::Send, windows::StdioError};
        use crate::{
            job_format::{JobState, Retry, WindowsPushSource},
            manifest::{Manifest, wire},
            push_binding::Principals,
            recovery::{
                checkpoint::{batch::Attempt, confirmation},
                reconcile::{Binding, Direction},
            },
        };

        let scratch = Scratch::new("push-stdio");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let source =
            WindowsPushSource::resolve(r"dir\file.txt".as_ref(), path.as_os_str()).unwrap();
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let open = || chain.open_push(&account, &source, "host", "in/file", None, principals);
        let (job, _) = open().unwrap();
        let attempt = job.new_attempt().unwrap();
        assert!(matches!(
            job.plan_push(&source, "host", "out/file", None),
            Err(PlanPushError::Index(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            job.plan_push(&source, "host", "in/file", Some([0; 32])),
            Err(PlanPushError::Source(crate::sender::SourceError::Plan(
                crate::plan::Error::ExpectationMismatch
            )))
        ));
        let file = job.plan_push(&source, "host", "in/file", None).unwrap();
        let binding = Binding {
            job: job.job(),
            initiator: principals.initiator,
            agent: principals.agent,
            direction: Direction::Push,
            source: &source.source_id(),
            parent: &[7; 16],
            final_name: "file",
            manifest_id: Manifest::parse(file.canonical(), None).unwrap().id(),
            expected: None,
            no_replace: true,
        };
        let mut output = Vec::new();
        let mut wrong = attempt;
        wrong.job ^= 1;
        let rejected = job.push_over_stdio(&binding, wrong, file, &mut io::empty(), &mut output);
        assert!(
            matches!(rejected, Err(TransferPushError::Index(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        assert!(output.is_empty());

        let prepared = open()
            .unwrap()
            .0
            .prepare_push(&source, "host", principals, "in/file", None)
            .unwrap();
        assert!(matches!(
            prepared.transfer_over_stdio(&mut io::empty(), &mut output),
            Err(TransferPushError::Handshake(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        output.clear();

        let hello = b"\0\0\0\x06XFER\x02\x05";
        let identity = |attempt: Attempt, number: u64| {
            let mut identity = attempt.job.to_be_bytes().to_vec();
            identity.extend(attempt.nonce.to_be_bytes());
            identity.extend(number.to_be_bytes());
            identity
        };
        let answered = |attempt, tag: &[u8; 4]| {
            let mut replies = hello.to_vec();
            replies.extend(41u32.to_be_bytes());
            replies.extend(identity(attempt, 1));
            replies.push(0);
            replies.extend(60u32.to_be_bytes());
            replies.extend(identity(attempt, 1));
            replies.extend(b"PRNT");
            replies.extend([7; 16]);
            replies.extend(76u32.to_be_bytes());
            replies.extend(identity(attempt, 2));
            replies.extend(tag);
            replies.extend(binding.manifest_id);
            replies
        };
        for (tag, kind) in [
            (b"TAKN", io::ErrorKind::AlreadyExists),
            (b"FULL", io::ErrorKind::StorageFull),
        ] {
            let prepared = open()
                .unwrap()
                .0
                .prepare_push(&source, "host", principals, "in/file", None)
                .unwrap();
            let replies = answered(prepared.attempt(), tag);
            assert!(matches!(
                prepared.transfer_over_stdio(&mut replies.as_slice(), &mut io::sink()),
                Err(TransferPushError::Refused(e)) if e.kind() == kind
            ));
        }

        let (job, _) = open().unwrap();
        assert!(matches!(job.state(), JobState::Requested));
        let prepared = job
            .prepare_push(&source, "host", principals, "in/file", None)
            .unwrap();
        let attempt = prepared.attempt();
        assert_eq!(attempt.job, binding.job);
        let replies = answered(attempt, b"HELD");
        let identity = identity(attempt, 1);
        let (locked, transfer) = prepared
            .transfer_over_stdio(&mut replies.as_slice(), &mut output)
            .unwrap();
        assert!(
            matches!(transfer, Err(StdioError::Source(Send(Transport(e)))) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        let mut request = hello.to_vec();
        request.extend(48u32.to_be_bytes());
        request.extend(&identity);
        request.extend(b"\x01in/file");
        request.extend(108u32.to_be_bytes());
        request.extend(&identity);
        request.extend(b"SRCE");
        request.extend(source.source_id());
        let mut material = identity[..32].to_vec();
        for principal in [principals.initiator, principals.agent] {
            material.extend((principal.len() as u64).to_be_bytes());
            material.extend(principal);
        }
        request.extend(blake3::derive_key(
            "lucifer xfer push principals v1",
            &material,
        ));
        let mut frames = output.strip_prefix(request.as_slice()).unwrap();
        let bytes = wire::read(&mut frames, attempt, 2, None).unwrap();
        confirmation::read_start(&mut frames, attempt, 3, binding.manifest_id).unwrap();
        assert!(frames.is_empty());
        assert!(
            matches!(chain.lock_job(&account, &source.request("host", "in/file")), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(locked);
        fs::remove_file(path.join("dir/file.txt")).unwrap();
        let (job, retry) = open().unwrap();
        assert_eq!(retry, Retry::Query);
        assert!(matches!(
            job.plan_push(&source, "host", "in/file", None),
            Err(PlanPushError::Index(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        let saved = job.state().plan().unwrap().unwrap();
        assert!(saved.binding == binding);
        assert_eq!(
            saved.manifest.id(),
            Manifest::parse(&bytes, None).unwrap().id()
        );
    }

    #[test]
    fn pushes_over_a_child_offer_the_greeting_for_their_expected_digest() {
        use super::super::{ProfilePath, TransferPushError};
        use crate::{
            control::is_unsupported_hello,
            job_format::{Retry, WindowsPushSource},
            layout::Layout,
            manifest::{self, Manifest},
            push_binding::Principals,
            recovery::{
                checkpoint::batch::Attempt,
                reconcile::{Binding, Direction},
            },
            sender::StdioError,
            ssh::{PushStatus, push_exchange, with_peer},
        };
        type Pushed = io::Result<((), Result<(), StdioError>)>;

        let scratch = Scratch::new("push-child");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let source =
            WindowsPushSource::resolve(r"dir\file.txt".as_ref(), path.as_os_str()).unwrap();
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let digest = *blake3::hash(b"contents").as_bytes();
        let encoded = manifest::encode(Layout::new(8).unwrap(), &digest, &[digest]).unwrap();

        for (remote, expected, other, mode) in [
            ("plain", None, Some(digest), "push-inner-mixed"),
            ("hashed", Some(digest), None, "mixed"),
        ] {
            let control = with_peer(mode, |child, greeting| {
                let attempt = Attempt { job: 1, nonce: 2 };
                push_exchange(child, greeting, other, attempt, |_, _| -> Pushed {
                    panic!("{mode}: the peer accepted the other greeting")
                })
            });
            assert!(
                matches!(
                    control.as_ref().map_err(io::Error::kind),
                    Err(io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof)
                ),
                "{mode}: {control:?}"
            );

            let open = || {
                chain
                    .open_push(&account, &source, "host", remote, expected, principals)
                    .unwrap()
            };

            let (job, retry) = open();
            assert_eq!(retry, Retry::Transfer);
            let prepared = job
                .prepare_push(&source, "host", principals, remote, expected)
                .unwrap();
            let Err(error) = with_peer(mode, |child, greeting| {
                prepared.transfer_over_child(child, greeting)
            }) else {
                panic!("{mode}: the fresh push passed the greeting");
            };
            assert!(
                matches!(&error, TransferPushError::Handshake(e) if is_unsupported_hello(e)),
                "{mode}: {error:?}"
            );

            let (job, retry) = open();
            assert_eq!(retry, Retry::Transfer);
            let binding = Binding {
                job: job.job(),
                initiator: principals.initiator,
                agent: principals.agent,
                direction: Direction::Push,
                source: &source.source_id(),
                parent: &[7; 16],
                final_name: remote,
                manifest_id: Manifest::parse(&encoded, None).unwrap().id(),
                expected,
                no_replace: true,
            };
            let started = job.save_plan(&binding, &encoded).unwrap();
            drop(started.record_start().unwrap());

            let (job, retry) = open();
            assert_eq!(retry, Retry::Query);
            let started = job
                .started_push(&source, "host", principals, remote, expected)
                .unwrap();
            let error = match with_peer(mode, |child, greeting| {
                started.resume_over_child(child, greeting, || panic!("staged without STAG 4"))
            }) {
                Err(error) | Ok(PushStatus::Failed(StdioError::OutcomeUnknown(error))) => error,
                Ok(status) => panic!("{mode}: {status:?}"),
            };
            assert!(is_unsupported_hello(&error), "{mode}: {error:?}");
        }
    }

    #[test]
    fn new_pull_retries_failed_greetings_and_publishes_over_pipes() -> io::Result<()> {
        use super::super::{NewPullError, ProfilePath, RecoveredPull};
        use crate::{
            account_format::PushPrincipals,
            control::progress::Transfer,
            job_format::{JobState, Retry, WindowsPullDestination},
            push_binding::Principals,
            recovery::reconcile::Action,
            ssh::run_with_attempt,
        };

        let account = Account::current()?;
        let (scratch, _) = new_receiver_fixture("new-pull-pipes", &account)?;
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let metadata = path.join("destination/.lucifer");
        fs::remove_file(metadata.join("lock"))?;
        fs::remove_dir(&metadata)?;
        let profile = || ProfilePath::open_path(path).unwrap();
        let pair = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        profile().import(&account, "host", &pair, || Ok(()))?;
        let chain = profile().open_index(&account).unwrap();
        let destination =
            WindowsPullDestination::resolve(r"destination\file".as_ref(), path.as_os_str())
                .unwrap();
        let file = path.join("destination/file");
        let ids = chain.push_principals(&account, "host")?.unwrap();
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let data = b"\0\r\n\x1a\xff";
        let digest = *blake3::hash(data).as_bytes();
        let hash = Some(digest);
        let open = || {
            chain
                .open_pull(&account, &destination, "host", "data", hash)
                .unwrap()
        };
        let id = open().0.job();
        let transfer = |mode: &str| {
            let (job, retry) = open();
            assert_eq!((job.job(), retry), (id, Retry::Transfer));
            assert!(matches!(job.state(), JobState::Requested));
            let mut pull = job
                .new_pull(&destination, "host", principals, "data", hash)
                .unwrap();
            run_with_attempt(
                mode,
                Transfer::Pull,
                pull.attempt(),
                |mut input, mut output| pull.transfer_over_stdio(&mut input, &mut output),
            )
        };
        for (mode, kind) in [
            ("pull-mixed", io::ErrorKind::Unsupported),
            ("pull-stall", io::ErrorKind::TimedOut),
            ("pull-inner-mixed", io::ErrorKind::Unsupported),
        ] {
            let error = transfer(mode).unwrap_err();
            assert!(
                matches!(error, NewPullError::Handshake(ref e) if e.kind() == kind),
                "{mode}: {error:?}"
            );
            assert!(!metadata.try_exists()?);
            assert!(!file.try_exists()?);
        }

        let (received, shutdown) = transfer("pull-agent").unwrap();
        shutdown?;
        assert_eq!(received, digest);
        assert_eq!(fs::read(file)?, data);
        drop(chain);
        let chain = profile().open_index(&account).unwrap();
        let ids = chain.push_principals(&account, "host")?.unwrap();
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let (job, retry) = chain
            .open_pull(&account, &destination, "host", "data", hash)
            .unwrap();
        assert_eq!((job.job(), retry), (id, Retry::Query));
        assert_eq!(
            job.query_started_pull(&destination, "host", principals, "data", hash)
                .unwrap(),
            Action::Completed
        );
        assert!(matches!(
            job.recover_started_pull(&destination, "host", principals, "data", hash),
            Ok(RecoveredPull::Completed { job, digest: saved }) if job == id && saved == digest
        ));
        Ok(())
    }

    #[test]
    fn new_pull_reads_manifest_2_before_the_destination_and_reopens_for_query() {
        use super::super::{NewPullError, OpenPullError, ProfilePath};
        use crate::{
            chunk,
            job_format::{JobState, Retry, WindowsPullDestination},
            layout::{Layout, MAX_SIZE},
            manifest::{self, Manifest, wire},
            push_binding::Principals,
            recovery::{
                checkpoint::{
                    SourceConfirmation,
                    batch::{Attempt, Request},
                    confirmation,
                },
                reconcile::{Action, Binding, Direction},
            },
        };

        let account = Account::current().unwrap();
        let (scratch, _) = new_receiver_fixture("new-pull", &account).unwrap();
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let metadata = path.join("destination/.lucifer");
        fs::remove_file(metadata.join("lock")).unwrap();
        fs::remove_dir(&metadata).unwrap();
        drop(super::create_metadata_directory(scratch.open().as_handle(), &account).unwrap());
        fs::rename(path.join(".lucifer"), path.join(".xfer")).unwrap();
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let destination =
            WindowsPullDestination::resolve(r"destination\file".as_ref(), path.as_os_str())
                .unwrap();
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let digest = *blake3::hash(b"abc").as_bytes();
        let hash = Some(digest);
        let invalid = || chain.open_pull(&account, &destination, "bad alias", "out/file", hash);
        let pull = invalid()
            .unwrap()
            .0
            .new_pull(&destination, "bad alias", principals, "out/file", hash)
            .unwrap();
        let (lock, result) = pull.transfer_over_ssh();
        assert!(matches!(
            result,
            Err(NewPullError::Handshake(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(
            matches!(invalid(), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(lock);
        assert_eq!(invalid().unwrap().1, Retry::Transfer);
        assert!(!metadata.try_exists().unwrap());

        let open = || chain.open_pull(&account, &destination, "host", "out/file", hash);

        let (job, retry) = open().unwrap();
        assert_eq!(retry, Retry::Transfer);
        let id = job.job();
        assert!(matches!(
            job.new_pull(&destination, "host", principals, "in/file", hash),
            Err(NewPullError::Index(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        let pull = open()
            .unwrap()
            .0
            .new_pull(&destination, "host", principals, "out/file", hash)
            .unwrap();
        assert!(
            matches!(open(), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        let attempt = pull.attempt();
        assert_eq!(attempt.job, id);
        let other = *blake3::hash(b"abd").as_bytes();
        let replaced = manifest::encode(Layout::new(3).unwrap(), &other, &[other]).unwrap();
        let mut replies = Vec::new();
        wire::write(
            &mut replies,
            attempt,
            2,
            &Manifest::parse(&replaced, None).unwrap(),
        )
        .unwrap();
        let mut output = Vec::new();
        let (lock, result) = pull.receive_over_stdio(&mut replies.as_slice(), &mut output);
        assert!(matches!(
            result,
            Err(NewPullError::Manifest(wire::ReadError::Manifest(
                manifest::Error::ExpectationMismatch
            )))
        ));
        assert!(output.is_empty());
        assert!(!metadata.try_exists().unwrap());
        assert!(
            matches!(open(), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(lock);

        let (job, retry) = open().unwrap();
        assert_eq!(retry, Retry::Transfer);
        assert!(matches!(job.state(), JobState::Requested));
        let mut pull = job
            .new_pull(&destination, "host", principals, "out/file", hash)
            .unwrap();
        let mut stale = pull.attempt();
        stale.nonce ^= 1;
        let hello = b"\0\0\0\x06XFER\x01\x03";
        let identity = |attempt: Attempt| {
            let mut identity = attempt.job.to_be_bytes().to_vec();
            identity.extend(attempt.nonce.to_be_bytes());
            identity.extend(1u64.to_be_bytes());
            identity
        };
        let request = |attempt: Attempt| {
            let body = [&identity(attempt)[..], b"\x02out/file"].concat();
            [&hello[..], &49u32.to_be_bytes(), &body].concat()
        };
        let accepted = |attempt: Attempt| {
            [&hello[..], &41u32.to_be_bytes(), &identity(attempt), b"\0"].concat()
        };
        assert!(matches!(
            pull.transfer_over_stdio(&mut accepted(stale).as_slice(), &mut output),
            Err(NewPullError::Handshake(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert_eq!(output, request(pull.attempt()));
        assert!(!metadata.try_exists().unwrap());
        assert!(
            matches!(open(), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(pull);
        output.clear();

        let (job, retry) = open().unwrap();
        assert_eq!(retry, Retry::Transfer);
        assert!(matches!(job.state(), JobState::Requested));
        let mut pull = job
            .new_pull(&destination, "host", principals, "out/file", hash)
            .unwrap();
        let attempt = pull.attempt();
        let encoded = manifest::encode(Layout::new(3).unwrap(), &digest, &[digest]).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let exchange = |attempt, mut replies: Vec<u8>| {
            let mut sent = Vec::new();
            chunk::request(
                &mut sent,
                Request {
                    attempt,
                    number: 1,
                    index: 0,
                },
            )
            .unwrap();
            wire::write(&mut replies, attempt, 2, &manifest).unwrap();
            replies.extend([&sent[4..], &3u32.to_be_bytes(), b"abc"].concat());
            let confirmed = SourceConfirmation {
                attempt,
                manifest_id: manifest.id(),
            };
            confirmation::write(&mut replies, 3, confirmed).unwrap();
            chunk::finish(&mut sent, attempt, 1).unwrap();
            (sent, replies)
        };
        let (sent, replies) = exchange(attempt, accepted(attempt));
        let mut input = replies.as_slice();
        let result = pull.transfer_over_stdio(&mut input, &mut output);
        assert_eq!(result.unwrap(), digest);
        assert!(
            matches!(open(), Err(OpenPullError::Index(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(pull);
        assert!(input.is_empty());
        let mut done = output
            .strip_prefix(request(attempt).as_slice())
            .unwrap()
            .strip_prefix(sent.as_slice())
            .unwrap();
        confirmation::read_completion(&mut done, attempt, 3, digest).unwrap();
        assert!(done.is_empty());
        assert_eq!(fs::read(path.join("destination/file")).unwrap(), b"abc");

        let (job, retry) = open().unwrap();
        assert_eq!((job.job(), retry), (id, Retry::Query));
        assert_eq!(
            job.query_started_pull(&destination, "host", principals, "out/file", hash)
                .unwrap(),
            Action::Completed
        );
        assert!(matches!(
            job.new_pull(&destination, "host", principals, "out/file", hash),
            Err(NewPullError::Index(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));

        let other =
            WindowsPullDestination::resolve(r"destination\other".as_ref(), path.as_os_str())
                .unwrap();
        let open_other = || {
            chain
                .open_pull(&account, &other, "host", "out/file", None)
                .unwrap()
        };
        let receive_other = |replies: &dyn Fn(Attempt) -> Vec<u8>| {
            let pull = open_other()
                .0
                .new_pull(&other, "host", principals, "out/file", None)
                .unwrap();
            let replies = replies(pull.attempt());
            pull.receive_over_stdio(&mut replies.as_slice(), &mut io::sink())
                .1
        };
        let refuse = |replies: &dyn Fn(Attempt) -> Vec<u8>, kind| {
            let result = receive_other(replies);
            assert!(
                matches!(&result, Err(NewPullError::Refused(e)) if e.kind() == kind),
                "{result:?}"
            );
            let (job, retry) = open_other();
            assert_eq!(retry, Retry::Transfer);
            assert!(matches!(job.state(), JobState::Requested));
        };
        let small = |attempt| exchange(attempt, Vec::new()).1;
        let large = |attempt| {
            let layout = Layout::new(MAX_SIZE).unwrap();
            let chunks = vec![digest; layout.count() as usize];
            let encoded = manifest::encode(layout, &digest, &chunks).unwrap();
            let mut replies = Vec::new();
            let manifest = Manifest::parse(&encoded, None).unwrap();
            wire::write(&mut replies, attempt, 2, &manifest).unwrap();
            replies
        };
        let taken = path.join("destination/other");
        fs::write(&taken, b"existing").unwrap();
        refuse(&small, io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&taken).unwrap(), b"existing");
        fs::remove_file(&taken).unwrap();
        refuse(&large, io::ErrorKind::StorageFull);
        assert_eq!(receive_other(&small).unwrap(), digest);
        assert_eq!(fs::read(&taken).unwrap(), b"abc");
        assert_eq!(open_other().1, Retry::Query);

        let planned =
            WindowsPullDestination::resolve(r"destination\planned".as_ref(), path.as_os_str())
                .unwrap();
        let open_planned = || {
            chain
                .open_pull(&account, &planned, "host", "out/file", None)
                .unwrap()
        };
        let job = open_planned().0;
        let changed = Binding {
            job: job.job(),
            initiator: principals.initiator,
            agent: principals.agent,
            direction: Direction::Pull,
            source: b"changed",
            parent: &[0; 16],
            final_name: "planned",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        drop(job.save_plan(&changed, &encoded).unwrap());
        fs::write(path.join("destination/planned"), b"existing").unwrap();
        let pull = open_planned()
            .0
            .new_pull(&planned, "host", principals, "out/file", None)
            .unwrap();
        let replies = small(pull.attempt());
        let (lock, result) = pull.receive_over_stdio(&mut replies.as_slice(), &mut io::sink());
        assert!(matches!(
            result,
            Err(NewPullError::Start(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        drop(lock);
        assert_eq!(open_planned().1, Retry::Transfer);

        let lost = WindowsPullDestination::resolve(r"destination\lost".as_ref(), path.as_os_str())
            .unwrap();
        let open_lost = || {
            chain
                .open_pull(&account, &lost, "host", "out/file", None)
                .unwrap()
        };
        let pull = open_lost()
            .0
            .new_pull(&lost, "host", principals, "out/file", None)
            .unwrap();
        let attempt = pull.attempt();
        let (sent, replies) = exchange(attempt, Vec::new());
        let mut written = vec![0; sent.len()];
        let mut input = replies.as_slice();
        let (lock, result) = pull.receive_over_stdio(&mut input, &mut written.as_mut_slice());
        assert!(matches!(
            result,
            Err(NewPullError::Published { digest: found, source })
                if found == digest && source.kind() == io::ErrorKind::WriteZero
        ));
        assert!(input.is_empty());
        assert_eq!(written, sent);
        drop(lock);
        let (job, retry) = open_lost();
        assert_eq!(retry, Retry::Query);
        assert_eq!(
            job.query_started_pull(&lost, "host", principals, "out/file", None)
                .unwrap(),
            Action::Completed
        );
        assert!(matches!(
            job.recover_started_pull(&lost, "host", principals, "out/file", None),
            Ok(super::super::RecoveredPull::Completed { job, digest: saved })
                if job == attempt.job && saved == digest
        ));
        assert_eq!(fs::read(path.join("destination/lost")).unwrap(), b"abc");
    }

    fn set_acl(path: &Path, extra: &str) {
        let status = Command::new("pwsh.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", r#"
                $ErrorActionPreference = 'Stop'
                $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
                $acl = Get-Acl -LiteralPath $env:XFER_TEST_PATH
                $acl.SetOwner($user)
                $acl.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;$user)" + $env:XFER_TEST_EXTRA, 'Access')
                Set-Acl -LiteralPath $env:XFER_TEST_PATH -AclObject $acl
            "#])
            .env("XFER_TEST_PATH", path)
            .env("XFER_TEST_EXTRA", extra)
            .status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn import_requires_confirmation_and_preserves_the_winning_pair() -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::account_format::PushPrincipals;

        let scratch = Scratch::new("index-import");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let profile = || ProfilePath::open_path(path).unwrap();
        let index = path.join(".xfer");
        let first = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        let other = PushPrincipals {
            initiator: [1; 16],
            agent: [3; 16],
        };
        let unexpected = || panic!("unexpected confirmation");
        let invalid = PushPrincipals {
            initiator: [1; 16],
            agent: [1; 16],
        };
        assert_eq!(
            profile()
                .import(&account, "lab", &invalid, unexpected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let cancel = || Err(io::ErrorKind::Interrupted.into());
        assert_eq!(
            profile()
                .import(&account, "lab", &first, cancel)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!index.try_exists()?);
        profile().import(&account, "lab", &first, || Ok(()))?;
        let pair = index.join(format!("principals-{}", blake3::hash(b"lab")));
        let writer = OpenOptions::new().write(true).open(pair)?;
        assert_eq!(
            profile()
                .import(&account, "lab", &first, unexpected)
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_SHARING_VIOLATION)
        );
        drop(writer);
        profile().import(&account, "lab", &first, unexpected)?;
        assert!(
            profile()
                .import(&account, "lab", &other, unexpected)
                .is_err()
        );
        let read = |alias| {
            profile()
                .open_index(&account)
                .unwrap()
                .push_principals(&account, alias)
        };
        let saved = read("lab")?.unwrap();
        assert_eq!((saved.initiator, saved.agent), ([1; 16], [2; 16]));
        assert!(read("Lab")?.is_none());

        assert!(
            profile()
                .import(&account, "Lab", &first, || {
                    profile().import(&account, "Lab", &other, || Ok(()))
                })
                .is_err()
        );
        let winner = read("Lab")?.unwrap();
        assert_eq!((winner.initiator, winner.agent), ([1; 16], [3; 16]));
        let leftover = index.join(format!("principals-{}.setup", blake3::hash(b"Lab")));
        assert_eq!(fs::read(&leftover)?, [[1; 16], [2; 16]].concat());
        assert_eq!(
            profile()
                .import(&account, "Lab", &other, unexpected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(leftover)?, [[1; 16], [2; 16]].concat());
        profile().import(&account, "lab", &first, unexpected)?;
        assert_eq!(
            profile()
                .import(&account, "new", &first, || {
                    set_acl(&index, "(A;;FR;;;BU)");
                    Ok(())
                })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        set_acl(&index, "");
        assert!(read("new")?.is_none());
        Ok(())
    }

    #[test]
    fn setup_preserves_principals_and_refuses_interrupted_or_competing_installs() -> io::Result<()>
    {
        use super::super::ProfilePath;
        use crate::account_format::Access;

        let scratch = Scratch::new("agent-setup");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let profile = || ProfilePath::open_path(path).unwrap();
        let agent = path.join(".xfer-agent");
        let staging = path.join(".xfer-agent.setup");
        let request = Some(Access::ReadCreate);
        let unexpected = || panic!("unexpected confirmation");
        assert_eq!(
            profile()
                .configure(&account, None, unexpected)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            profile()
                .configure(&account, request, || Err(io::ErrorKind::Interrupted.into()))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!agent.try_exists()? && !staging.try_exists()?);

        let installed = profile().configure(&account, request, || Ok(()))?;
        assert!(!staging.try_exists()?);
        assert_eq!(installed.access, Access::ReadCreate);
        let pair = [installed.ids.initiator, installed.ids.agent].concat();
        assert_eq!(fs::read(agent.join("principals"))?, pair);
        assert_eq!(fs::read(agent.join("access"))?, b"read-create\n");
        for retry in [None, request] {
            let saved = profile().configure(&account, retry, unexpected)?;
            assert_eq!(saved.access, Access::ReadCreate);
            assert_eq!([saved.ids.initiator, saved.ids.agent].concat(), pair);
        }
        assert!(
            profile()
                .configure(&account, Some(Access::Read), unexpected)
                .is_err()
        );

        let backup = path.join("backup");
        fs::rename(&agent, &backup)?;
        assert!(
            profile()
                .configure(&account, Some(Access::Read), || fs::rename(&backup, &agent))
                .is_err()
        );
        assert_eq!(fs::read(staging.join("access"))?, b"read\n");
        assert_eq!(
            profile()
                .configure(&account, None, unexpected)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(staging.join("access"))?, b"read\n");
        assert_eq!(fs::read(agent.join("principals"))?, pair);
        assert_eq!(fs::read(agent.join("access"))?, b"read-create\n");
        Ok(())
    }

    fn eight_chunk_manifest() -> Vec<u8> {
        use crate::layout::{CHUNK_SIZE, Layout};
        let layout = Layout::new(8 * u64::from(CHUNK_SIZE)).unwrap();
        crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 8]).unwrap()
    }

    fn occupy_request_slots<'a>(
        held: &'a super::super::LockedReceiverParent<'_>,
        encoded: &'a [u8],
        budget: RequestBudget,
    ) -> io::Result<Coordinator<impl StageStore + 'a>> {
        use crate::{
            manifest::Manifest,
            recovery::{
                checkpoint::batch::Attempt,
                reconcile::{Binding, Direction},
            },
        };
        let manifest = Manifest::parse(encoded, None).unwrap();
        let request = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"server",
            direction: Direction::Pull,
            source: b"busy",
            parent: held.parent_id(),
            final_name: "busy",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        let attempt = Attempt {
            job: request.job,
            nonce: 42,
        };
        let mut busy = held
            .admit(&request, encoded)?
            .create_receiver(attempt.nonce, budget)?;
        let mut batch = busy.batch(&manifest).unwrap();
        for index in 0..8 {
            batch.request(attempt, index).unwrap();
        }
        drop(batch);
        Ok(busy)
    }

    #[test]
    fn new_and_resumed_pulls_share_request_slots() -> io::Result<()> {
        use super::super::{LockedReceiverParent, NewPullError, ProfilePath, ResumePullError};
        use crate::{
            chunk,
            job_format::{Retry, WindowsPullDestination},
            manifest::{Manifest, wire},
            push_binding::Principals,
            recovery::checkpoint::batch::{Error, ReceiveError, Request},
        };
        let account = Account::current()?;
        let budget = RequestBudget::default();
        let (_busy, anchor) = new_receiver_fixture("budget-busy", &account)?;
        let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
        let encoded = eight_chunk_manifest();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let busy = occupy_request_slots(&held, &encoded, budget.clone())?;

        let (scratch, root) = new_receiver_fixture("budget-pull", &account)?;
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        drop(super::create_metadata_directory(
            root.as_handle(),
            &account,
        )?);
        fs::rename(path.join(".lucifer"), path.join(".xfer"))?;
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let destination =
            WindowsPullDestination::resolve(r"destination\file".as_ref(), path.as_os_str())?;
        let open = || {
            chain
                .open_pull(&account, &destination, "host", "data", None)
                .unwrap()
        };
        let (job, retry) = open();
        assert_eq!(retry, Retry::Transfer);
        let pull = job
            .new_pull(&destination, "host", principals, "data", None)
            .unwrap()
            .with_request_budget(budget.clone());
        let first = pull.attempt();
        let mut input = Vec::new();
        let mut output = Vec::new();
        wire::write(&mut input, first, 2, &manifest)?;
        let (lock, result) = pull.receive_over_stdio(&mut input.as_slice(), &mut output);
        assert!(matches!(
            result,
            Err(NewPullError::Receive(ReceiveError::Batch(Error::Full)))
        ));
        assert!(output.is_empty());
        drop(lock);

        let retry_pull = || -> io::Result<_> {
            let (job, retry) = open();
            assert_eq!((job.job(), retry), (first.job, Retry::Query));
            let resume = job
                .resume_started_pull(&destination, "host", principals, "data", None)
                .unwrap()
                .with_request_budget(budget.clone());
            let attempt = resume.attempt();
            let mut input = Vec::new();
            let mut output = Vec::new();
            wire::write(&mut input, attempt, 2, &manifest)?;
            let result = resume.receive_over_stdio(&mut input.as_slice(), &mut output);
            Ok((attempt, result, output))
        };
        let (_, result, output) = retry_pull()?;
        assert!(matches!(
            result,
            Err(ResumePullError::Receive(ReceiveError::Batch(Error::Full)))
        ));
        assert!(output.is_empty());
        drop(busy);
        let (attempt, result, output) = retry_pull()?;
        assert!(
            matches!(result, Err(ResumePullError::Receive(ReceiveError::Transport(e))) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        let mut expected = Vec::new();
        chunk::request(
            &mut expected,
            Request {
                attempt,
                number: 1,
                index: 0,
            },
        )?;
        assert_eq!(output, expected);
        assert!(!path.join("destination/file").try_exists()?);
        Ok(())
    }

    #[test]
    fn resumed_pull_stays_complete_after_agent_exit_failure() -> io::Result<()> {
        resume_over_pipes("pull-agent")?;
        resume_over_pipes("pull-agent-fail")
    }

    fn resume_over_pipes(mode: &str) -> io::Result<()> {
        use super::super::{NewPullError, ProfilePath};
        use crate::{
            job_format::{Retry, WindowsPullDestination},
            layout::Layout,
            manifest::{self, Manifest, wire},
            push_binding::Principals,
            recovery::{checkpoint::batch::ReceiveError, reconcile::Action},
            ssh::{PULL_DATA, run_pull_agent},
        };

        let account = Account::current()?;
        let (scratch, anchor) = new_receiver_fixture(mode, &account)?;
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        drop(super::create_metadata_directory(
            anchor.as_handle(),
            &account,
        )?);
        fs::rename(path.join(".lucifer"), path.join(".xfer"))?;
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let destination =
            WindowsPullDestination::resolve(r"destination\file".as_ref(), path.as_os_str())
                .unwrap();
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let digest = *blake3::hash(PULL_DATA).as_bytes();
        let hash = Some(digest);
        let open = || {
            chain
                .open_pull(&account, &destination, "host", "data", hash)
                .unwrap()
        };
        let (job, retry) = open();
        assert_eq!(retry, Retry::Transfer);
        let pull = job
            .new_pull(&destination, "host", principals, "data", hash)
            .unwrap();
        let first = pull.attempt();
        let encoded = manifest::encode(
            Layout::new(PULL_DATA.len() as u64).unwrap(),
            &digest,
            &[digest],
        )
        .unwrap();
        let mut replies = Vec::new();
        wire::write(
            &mut replies,
            first,
            2,
            &Manifest::parse(&encoded, None).unwrap(),
        )
        .unwrap();
        let (lock, result) = pull.receive_over_stdio(&mut replies.as_slice(), &mut io::sink());
        assert!(
            matches!(result, Err(NewPullError::Receive(ReceiveError::Transport(e))) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        drop(lock);
        let file = path.join("destination/file");
        assert!(!file.try_exists()?);

        let (job, retry) = open();
        assert_eq!((job.job(), retry), (first.job, Retry::Query));
        let resume = job
            .resume_started_pull(&destination, "host", principals, "data", hash)
            .unwrap();
        assert_ne!(resume.attempt().nonce, first.nonce);
        let shutdown = run_pull_agent(mode, resume.attempt(), |mut input, mut output| {
            resume.transfer_over_stdio(&mut input, &mut output).unwrap();
            Ok(())
        })?;
        if mode == "pull-agent" {
            shutdown?;
        } else {
            assert_eq!(shutdown.unwrap_err().kind(), io::ErrorKind::Other);
        }
        drop(job);
        assert_eq!(fs::read(file)?, PULL_DATA);
        let (job, retry) = open();
        assert_eq!((job.job(), retry), (first.job, Retry::Query));
        assert_eq!(
            job.query_started_pull(&destination, "host", principals, "data", hash)
                .unwrap(),
            Action::Completed
        );
        Ok(())
    }

    pub(crate) fn serve_test_pull(payload: &[u8]) -> io::Result<()> {
        let scratch = Scratch::new("pipe-pull");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        super::super::ProfilePath::open_path(path)
            .unwrap()
            .configure(
                &Account::current()?,
                Some(crate::account_format::Access::Read),
                || Ok(()),
            )?;
        let (account, chain) = open_test_agent(path)?;
        let root = chain.open_pull_root(&account)?.unwrap();
        create_private_file(root.as_handle(), "data", &account)?.write_all(payload)?;
        drop(root);
        let (input, output) = crate::windows_pipe::agent_stdio()?;
        crate::control::serve_like_cli(input, output, || Ok((account, chain))).unwrap();
        Ok(())
    }

    pub(crate) fn serve_test_push(profile: &Path) -> io::Result<()> {
        let (input, output) = crate::windows_pipe::agent_stdio()?;
        crate::control::serve_like_cli(input, output, || open_test_profile(profile)).unwrap();
        Ok(())
    }

    fn open_test_agent(path: &Path) -> io::Result<(Account, super::super::ProfileChain)> {
        open_test_profile(path).map_err(Into::into)
    }

    fn open_test_profile(
        path: &Path,
    ) -> Result<(Account, super::super::ProfileChain), super::super::ProfileError> {
        let account = Account::current().map_err(super::super::ProfileError::Setup)?;
        let chain = super::super::ProfilePath::open_path(path)?.open_agent(&account)?;
        Ok((account, chain))
    }

    #[test]
    fn import_serves_only_the_current_private_configuration() -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::{account_format::Access, control::serve_from};

        let scratch = Scratch::new("agent-import");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let config = ProfilePath::open_path(path).unwrap().configure(
            &account,
            Some(Access::Create),
            || Ok(()),
        )?;
        let hello = b"\0\0\0\x06XFER\x01\x09";
        let mut output = Vec::new();
        serve_from(&hello[..], &mut output, || open_test_profile(path))
            .map_err(crate::control::AgentError::into_exchange)?;
        let mut expected = hello.to_vec();
        expected.extend([0, 0, 0, 33, 2]);
        expected.extend(config.ids.initiator);
        expected.extend(config.ids.agent);
        assert_eq!(output, expected);

        set_acl(&path.join(".xfer-agent/access"), "(A;;FR;;;BU)");
        output.clear();
        let error = serve_from(&hello[..], &mut output, || open_test_profile(path))
            .unwrap_err()
            .into_exchange();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(output, hello);

        output.clear();
        let inspect = b"\0\0\0\x06XFER\x01\x41";
        let mut body = b"nonce-0123456789\x02".to_vec();
        body.extend(config.ids.initiator);
        body.extend(config.ids.agent);
        body.extend(b"data");
        let input = [&inspect[..], &(body.len() as u32).to_be_bytes(), &body].concat();
        serve_from(input.as_slice(), &mut output, || open_test_profile(path))
            .map_err(crate::control::AgentError::into_exchange)?;
        assert_eq!(
            output,
            [&inspect[..], b"\0\0\0\x12nonce-0123456789\x02\x05"].concat()
        );
        Ok(())
    }

    #[test]
    fn inspect_requires_a_complete_private_agent_configuration() -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::account_format::Access;

        let scratch = Scratch::new("agent-inspect");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let leaf = path.join(".xfer-agent");
        fs::create_dir(&leaf)?;
        set_acl(&leaf, "");
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_agent(&account)
            .unwrap();
        let inspect = || chain.inspect(&account);
        let error = || inspect().err().unwrap();
        assert_eq!(error().kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read_dir(&leaf)?.count(), 0);

        let root = leaf.join("root");
        fs::create_dir(&root)?;
        set_acl(&root, "");
        let pair = [[1; 16], [2; 16]].concat();
        create_private_file(chain.agent_directory(), "principals", &account)?.write_all(&pair)?;
        assert_eq!(error().kind(), io::ErrorKind::NotFound);
        let mut writer = create_private_file(chain.agent_directory(), "access", &account)?;
        writer.write_all(b"read-create\n")?;
        assert_eq!(error().raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        drop(writer);
        let config = inspect()?;
        assert_eq!(config.access, Access::ReadCreate);
        assert_eq!((config.ids.initiator, config.ids.agent), ([1; 16], [2; 16]));

        let policy = leaf.join("access");
        fs::write(&policy, b"read\ncreate\n")?;
        assert_eq!(error().kind(), io::ErrorKind::InvalidData);
        fs::write(&policy, b"read\n")?;
        let ids = leaf.join("principals");
        fs::write(&ids, [1; 32])?;
        assert_eq!(error().kind(), io::ErrorKind::InvalidData);
        fs::write(&ids, pair)?;
        assert_eq!(inspect()?.access, Access::Read);
        for changed in [&root, &ids, &policy, &leaf] {
            set_acl(changed, "(A;;FR;;;BU)");
            assert_eq!(error().kind(), io::ErrorKind::PermissionDenied);
            set_acl(changed, "");
            assert_eq!(inspect()?.access, Access::Read);
        }
        Ok(())
    }

    #[test]
    fn remote_inspection_checks_ids_and_access_before_lookup_and_leaves_no_records()
    -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::{
            account_format::{Access, PushPrincipals},
            control::inspect::{Refusal, Remote},
            layout::Layout,
        };

        fn tree(dir: &Path, out: &mut Vec<(PathBuf, Option<Vec<u8>>)>) -> io::Result<()> {
            for entry in fs::read_dir(dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    out.push((path.clone(), None));
                    tree(&path, out)?;
                } else {
                    out.push((path.clone(), Some(fs::read(&path)?)));
                }
            }
            Ok(())
        }

        let scratch = Scratch::new("agent-dry-run");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&account, Some(Access::ReadCreate), || Ok(()))?
            .ids;
        let agent = path.join(".xfer-agent");
        let root = agent.join("root");
        fs::write(root.join("data"), b"abc")?;
        set_acl(&root.join("data"), "");
        fs::create_dir(root.join("dir"))?;
        set_acl(&root.join("dir"), "");
        fs::write(root.join("dir").join("file.txt"), b"contents")?;
        fs::create_dir(root.join("shared"))?;
        set_acl(&root.join("shared"), "(A;;FR;;;BU)");
        let records = || -> io::Result<_> {
            let mut out = Vec::new();
            tree(&agent, &mut out)?;
            out.sort();
            Ok(out)
        };
        let before = records()?;
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_agent(&account)
            .unwrap();
        let inspect = |ids: &PushPrincipals, remote: Remote, name: &str| {
            chain.inspect_remote(&account, ids, remote, name)
        };
        let layout = Layout::new(5).unwrap();
        let push = Remote::Push(layout);
        let pull = Remote::Pull;
        let policy = agent.join("access");

        fs::write(&policy, b"read\n")?;
        for stale in [
            PushPrincipals {
                initiator: [9; 16],
                agent: ids.agent,
            },
            PushPrincipals {
                initiator: ids.initiator,
                agent: [9; 16],
            },
        ] {
            assert_eq!(inspect(&stale, push, "data"), Err(Refusal::Principals));
            assert_eq!(inspect(&stale, pull, "missing"), Err(Refusal::Principals));
        }
        assert_eq!(inspect(&ids, push, "data"), Err(Refusal::Denied));
        assert_eq!(inspect(&ids, push, "missing/new"), Err(Refusal::Denied));
        assert_eq!(inspect(&ids, pull, "data"), Ok(Layout::new(3).unwrap()));
        fs::write(&policy, b"create\n")?;
        assert_eq!(inspect(&ids, pull, "missing"), Err(Refusal::Denied));
        assert_eq!(inspect(&ids, pull, "data"), Err(Refusal::Denied));
        assert_eq!(inspect(&ids, push, "new"), Ok(layout));
        fs::write(&policy, b"read-create\n")?;

        assert_eq!(inspect(&ids, pull, "data"), Ok(Layout::new(3).unwrap()));
        assert_eq!(
            inspect(&ids, pull, "dir/file.txt"),
            Ok(Layout::new(8).unwrap())
        );
        assert_eq!(inspect(&ids, push, "new"), Ok(layout));
        assert_eq!(inspect(&ids, push, "dir/new"), Ok(layout));
        assert_eq!(inspect(&ids, push, "data"), Err(Refusal::Collision));
        assert_eq!(inspect(&ids, push, "dir/FILE.txt"), Err(Refusal::Collision));
        assert_eq!(inspect(&ids, push, "missing/new"), Err(Refusal::Missing));
        assert_eq!(inspect(&ids, pull, "missing"), Err(Refusal::Missing));
        assert_eq!(inspect(&ids, pull, "dir/missing"), Err(Refusal::Missing));
        assert_eq!(
            inspect(&ids, pull, r"dir\file.txt"),
            Err(Refusal::UnsupportedSource)
        );
        assert_eq!(inspect(&ids, push, r"dir\new"), Err(Refusal::Io));
        assert_eq!(inspect(&ids, push, "shared/new"), Err(Refusal::Io));
        set_acl(&root, "(A;;FR;;;BU)");
        assert_eq!(inspect(&ids, pull, "data"), Err(Refusal::Setup));
        set_acl(&root, "");

        assert_eq!(records()?, before);
        Ok(())
    }

    #[test]
    fn pull_root_requires_read_access_and_serves_the_configured_file() -> io::Result<()> {
        use super::super::{AgentDirectoryError, ProfilePath};
        use crate::{
            account_format::Access,
            chunk,
            control::AgentError,
            manifest::{Manifest, wire},
            recovery::checkpoint::{
                batch::{Attempt, Request},
                confirmation,
            },
            sender::windows::{Error as SourceError, RootedSource, StdioError},
        };

        let scratch = Scratch::new("agent-pull-root");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        ProfilePath::open_path(path).unwrap().configure(
            &Account::current()?,
            Some(Access::Create),
            || Ok(()),
        )?;
        let agent = path.join(".xfer-agent");
        let data = agent.join("root").join("data");
        fs::write(&data, b"abc")?;
        set_acl(&data, "");
        let (account, chain) = open_test_agent(path)?;
        assert!(chain.open_pull_root(&account)?.is_none());

        let attempt = Attempt { job: 1, nonce: 2 };
        let request = Request {
            attempt,
            number: 1,
            index: 0,
        };
        let digest = blake3::hash(b"abc");
        let mut input = Vec::new();
        chunk::request(&mut input, request)?;
        let before_finish = input.len();
        chunk::finish(&mut input, attempt, 1)?;
        let before_done = input.len();
        input.extend(76u32.to_be_bytes());
        input.extend(attempt.job.to_be_bytes());
        input.extend(attempt.nonce.to_be_bytes());
        input.extend(3u64.to_be_bytes());
        input.extend(b"DONE");
        input.extend(digest.as_bytes());
        let outer = b"\0\0\0\x06XFER\x01\x13";
        let inner = b"\0\0\0\x06XFER\x01\x03";
        let mut id = attempt.job.to_be_bytes().to_vec();
        id.extend(attempt.nonce.to_be_bytes());
        id.extend(1u64.to_be_bytes());
        let mut exchange = [
            outer.as_slice(),
            inner,
            &45u32.to_be_bytes(),
            &id,
            b"\x02data",
        ]
        .concat();
        let request_end = exchange.len();
        exchange.extend(&input);
        let serve = |exchange: &[u8]| -> io::Result<_> {
            let mut recorded = Vec::new();
            let result =
                crate::control::serve_from(exchange, &mut recorded, || open_test_profile(path));
            let mut records = recorded.strip_prefix(outer).unwrap();
            let mut decoder = crate::control::progress::Decoder::new(attempt);
            let mut progress = Vec::new();
            let mut decoded = Vec::new();
            while !records.is_empty() {
                let mut buf = [0; 256];
                let n = decoder.read(&mut records, &mut buf, || progress.push(decoded.len()))?;
                assert_ne!(n, 0);
                decoded.extend_from_slice(&buf[..n]);
            }
            assert!(decoder.at_boundary());
            Ok((result, decoded, progress))
        };
        let (denied, bytes, progress) = serve(&exchange)?;
        assert!(matches!(denied, Err(AgentError::Denied)));
        assert_eq!(bytes, inner);
        assert!(progress.is_empty());

        let root = agent.join("root");
        let away = agent.join("root-away");
        fs::rename(&root, &away)?;
        assert!(matches!(
            chain.open_pull_root(&account),
            Err(AgentDirectoryError::RootOpen(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        let (missing, bytes, progress) = serve(&exchange)?;
        assert!(matches!(
            missing,
            Err(AgentError::Prepare(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        assert_eq!(bytes, inner);
        assert!(progress.is_empty());
        fs::rename(&away, &root)?;
        set_acl(&root, "(A;;FR;;;BU)");
        assert!(matches!(
            chain.open_pull_root(&account),
            Err(AgentDirectoryError::RootAcl(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        let (invalid, bytes, progress) = serve(&exchange)?;
        assert!(matches!(
            invalid,
            Err(AgentError::Prepare(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert_eq!(
            bytes,
            [inner.as_slice(), &41u32.to_be_bytes(), &id, &[11]].concat()
        );
        assert!(progress.is_empty());
        set_acl(&root, "");
        let principals = agent.join("principals");
        set_acl(&principals, "(A;;FR;;;BU)");
        assert!(matches!(
            chain.open_pull_root(&account),
            Err(AgentDirectoryError::Setup(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        let (setup, bytes, progress) = serve(&exchange)?;
        assert!(matches!(
            setup,
            Err(AgentError::Prepare(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert_eq!(bytes, inner);
        assert!(progress.is_empty());
        set_acl(&principals, "");

        for policy in [&b"read\n"[..], b"read-create\n"] {
            fs::write(agent.join("access"), policy)?;
            let root = chain.open_pull_root(&account)?.unwrap();
            let mut work = Vec::new();
            let source =
                RootedSource::plan_with_progress(root.as_handle(), "data", None, |bytes| {
                    work.push(bytes);
                    Ok(())
                })
                .unwrap();
            assert_eq!(work, [3]);
            let mut output = Vec::new();
            let mut requests = &input[..];
            source
                .serve_pull_over_stdio(attempt, 2, 3, &mut requests, &mut output)
                .unwrap();
            assert!(requests.is_empty());
            let mut replies = &output[..];
            let canonical = wire::read(&mut replies, attempt, 2, None).unwrap();
            let manifest = Manifest::parse(&canonical, None).unwrap();
            assert_eq!(manifest.file_digest(), digest.as_bytes());
            assert_eq!(
                chunk::read_reply(&mut replies, request, manifest.layout())?,
                b"abc"
            );
            let confirmation_len = replies.len();
            confirmation::read(&mut replies, attempt, 3, manifest.id())?;
            assert!(replies.is_empty());
            let (result, decoded, progress) = serve(&exchange)?;
            result.unwrap();
            assert_eq!(progress, [inner.len()]);
            let expected = [inner.as_slice(), &41u32.to_be_bytes(), &id, &[0], &output].concat();
            assert_eq!(decoded, expected);
            let (interrupted, decoded, _) = serve(&exchange[..request_end + before_finish])?;
            assert!(matches!(
                interrupted,
                Err(AgentError::Transfer(StdioError::Source(SourceError::Send(
                    crate::sender::Error::Transport(error)
                )))) if error.kind() == io::ErrorKind::UnexpectedEof
            ));
            assert_eq!(decoded, expected[..expected.len() - confirmation_len]);

            let (lost, decoded, _) = serve(&exchange[..request_end + before_done])?;
            assert!(matches!(
                lost,
                Err(AgentError::Transfer(StdioError::OutcomeUnknown(_)))
            ));
            assert_eq!(decoded, expected);
        }

        fs::remove_file(&data)?;
        let (missing, decoded, _) = serve(&exchange)?;
        assert!(
            matches!(missing, Err(AgentError::Plan(SourceError::Io(error))) if error.kind() == io::ErrorKind::NotFound)
        );
        assert_eq!(decoded, inner);
        Ok(())
    }

    #[test]
    fn agent_gives_up_on_a_peer_that_stalls_at_any_point_of_a_pull() -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::{
            account_format::Access,
            chunk,
            control::{AgentError, serve_from, serve_with_short_stage},
            recovery::checkpoint::batch::{Attempt, Request},
            sender::windows::{Error as SourceError, StdioError},
            ssh::Stage,
        };
        use std::{
            sync::mpsc,
            thread,
            time::{Duration, Instant},
        };

        // Long enough that only the stalled operation can outlast it.
        const LIMIT: Duration = Duration::from_secs(1);
        const WATCHDOG: Duration = Duration::from_secs(30);

        let scratch = Scratch::new("agent-pull-stall");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        ProfilePath::open_path(path).unwrap().configure(
            &Account::current()?,
            Some(Access::Read),
            || Ok(()),
        )?;
        let (account, chain) = open_test_agent(path)?;
        let root = chain.open_pull_root(&account)?.unwrap();
        create_private_file(root.as_handle(), "data", &account)?.write_all(b"abc")?;
        drop(root);
        drop(chain);

        let attempt = Attempt { job: 1, nonce: 2 };
        let outer = b"\0\0\0\x06XFER\x01\x13";
        let inner = b"\0\0\0\x06XFER\x01\x03";
        let mut id = attempt.job.to_be_bytes().to_vec();
        id.extend(attempt.nonce.to_be_bytes());
        id.extend(1u64.to_be_bytes());
        let mut exchange = [
            outer.as_slice(),
            inner,
            &45u32.to_be_bytes(),
            &id,
            b"\x02data",
        ]
        .concat();
        let after_request = exchange.len();
        let request = Request {
            attempt,
            number: 1,
            index: 0,
        };
        chunk::request(&mut exchange, request)?;
        let after_chunk = exchange.len();
        // The end frame is the last thing this peer sends. DONE never comes.
        chunk::finish(&mut exchange, attempt, 1)?;

        // The peer sends `sent`, keeps both pipes open and says nothing more.
        // The agent must stop where an EOF would have stopped it.
        let stall = |sent: &[u8], stage: Stage| -> io::Result<AgentError> {
            let (agent_input, mut peer_output) = io::pipe()?;
            let (mut peer_input, agent_output) = io::pipe()?;
            peer_output.write_all(sent)?;
            let profile = path.to_path_buf();
            let (send, recv) = mpsc::channel();
            let started = Instant::now();
            thread::spawn(move || {
                let open = || open_test_profile(&profile);
                send.send(serve_with_short_stage(
                    agent_input,
                    agent_output,
                    open,
                    stage,
                    LIMIT,
                ))
            });
            let error = recv
                .recv_timeout(WATCHDOG)
                .expect("the agent kept waiting for a stalled peer")
                .unwrap_err();
            assert!(started.elapsed() >= LIMIT, "{stage:?}: {error:?}");
            let mut received = Vec::new();
            peer_input.read_to_end(&mut received)?;
            drop(peer_output);
            let mut before_eof = Vec::new();
            serve_from(sent, &mut before_eof, || open_test_profile(path)).unwrap_err();
            assert_eq!(received, before_eof, "{stage:?}: {error:?}");
            Ok(error)
        };
        let timed_out = |error: &io::Error, message: &str| {
            error.kind() == io::ErrorKind::TimedOut && error.to_string() == message
        };
        let timed_out_without_a_stage = |error: &io::Error| {
            error.kind() == io::ErrorKind::TimedOut && error.get_ref().is_none()
        };

        let error = stall(b"", Stage::Greeting)?;
        assert!(
            matches!(&error, AgentError::Exchange(e) if timed_out(e, "SSH greeting timeout after 30s")),
            "{error:?}"
        );

        // Neither the inner hello nor the request arrives. Inspect and the
        // base feature wait for their request under the same deadline.
        for sent in [
            &exchange[..outer.len()],
            &exchange[..outer.len() + inner.len()],
            b"\0\0\0\x06XFER\x01\x41",
            b"\0\0\0\x06XFER\x01\x01",
        ] {
            let error = stall(sent, Stage::Response)?;
            assert!(
                matches!(&error, AgentError::Exchange(e) if timed_out(e, "response or progress timeout after 30s")),
                "{error:?}"
            );
        }

        // The agent has sent the manifest. No request follows.
        let error = stall(&exchange[..after_request], Stage::Transfer)?;
        assert!(
            matches!(
                &error,
                AgentError::Transfer(StdioError::Source(SourceError::Send(
                    crate::sender::Error::Transport(e)
                ))) if timed_out_without_a_stage(e)
            ),
            "{error:?}"
        );

        // The agent has sent the chunk. No end frame follows.
        let error = stall(&exchange[..after_chunk], Stage::Transfer)?;
        assert!(
            matches!(
                &error,
                AgentError::Transfer(StdioError::Source(SourceError::Send(
                    crate::sender::Error::Transport(e)
                ))) if timed_out(e, "transfer progress timeout after 120s")
            ),
            "{error:?}"
        );

        // CONF is sent. A receiver that never answers leaves the outcome unknown.
        let error = stall(&exchange, Stage::Transfer)?;
        assert!(
            matches!(
                &error,
                AgentError::Transfer(StdioError::OutcomeUnknown(e))
                    if e.kind() == io::ErrorKind::TimedOut
            ),
            "{error:?}"
        );
        Ok(())
    }

    struct Decoded<R>(R, crate::control::progress::Decoder);

    impl<R: Read> Read for Decoded<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1.read(&mut self.0, buf, || ())
        }
    }

    #[test]
    fn agent_waits_while_the_receiver_of_a_resumed_pull_rehashes_its_stage() -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::{
            account_format::Access,
            chunk,
            control::{self, progress, serve_with_short_transfer},
            manifest::{Manifest, wire},
            recovery::checkpoint::{
                batch::{Attempt, Request},
                confirmation,
            },
        };
        use std::{sync::mpsc, thread, time::Duration};

        // Long enough that only the receiver's rehash can outlast it.
        const LIMIT: Duration = Duration::from_secs(5);
        const REHASH: Duration = Duration::from_secs(6);
        const WATCHDOG: Duration = Duration::from_secs(30);

        let scratch = Scratch::new("agent-pull-stage-wait");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        ProfilePath::open_path(path).unwrap().configure(
            &Account::current()?,
            Some(Access::Read),
            || Ok(()),
        )?;
        let (account, chain) = open_test_agent(path)?;
        let root = chain.open_pull_root(&account)?.unwrap();
        create_private_file(root.as_handle(), "data", &account)?.write_all(b"abc")?;
        drop(root);
        drop(chain);

        let attempt = Attempt { job: 1, nonce: 2 };
        let (agent_input, mut receiver_output) = io::pipe()?;
        let (mut receiver_input, agent_output) = io::pipe()?;
        let profile = path.to_path_buf();
        let (send, recv) = mpsc::channel();
        thread::spawn(move || {
            let open = || open_test_profile(&profile);
            send.send(serve_with_short_transfer(
                agent_input,
                agent_output,
                open,
                LIMIT,
                WATCHDOG,
            ))
        });

        let received = (move || -> io::Result<Vec<u8>> {
            progress::start(
                &mut receiver_input,
                &mut receiver_output,
                progress::Transfer::Pull,
            )?;
            let mut replies = Decoded(receiver_input, progress::Decoder::new(attempt));
            control::initiate_pull(&mut replies, &mut receiver_output, attempt, "data")?;
            let canonical = wire::read(&mut replies, attempt, 2, None).unwrap();
            let manifest = Manifest::parse(&canonical, None).unwrap();
            thread::sleep(REHASH);
            let request = Request {
                attempt,
                number: 1,
                index: 0,
            };
            chunk::request(&mut receiver_output, request)?;
            let bytes = chunk::read_reply(&mut replies, request, manifest.layout())?;
            chunk::finish(&mut receiver_output, attempt, 1)?;
            confirmation::read(&mut replies, attempt, 3, manifest.id())?;
            let mut done = 76u32.to_be_bytes().to_vec();
            done.extend(attempt.job.to_be_bytes());
            done.extend(attempt.nonce.to_be_bytes());
            done.extend(3u64.to_be_bytes());
            done.extend(b"DONE");
            done.extend(blake3::hash(b"abc").as_bytes());
            receiver_output.write_all(&done)?;
            Ok(bytes)
        })();
        recv.recv_timeout(WATCHDOG)
            .expect("the agent kept waiting after DONE")
            .unwrap();
        assert_eq!(received?, b"abc");
        Ok(())
    }

    type Pushed = (
        crate::push_binding::PushBinding,
        Result<Result<(), crate::sender::windows::StdioError>, crate::sender::OfferError>,
    );

    fn push_to_agent(
        destination: super::super::PushDestination<'_>,
        source: crate::sender::windows::RootedSource<'_>,
        principals: crate::push_binding::Principals<'_>,
        expected: Option<crate::manifest::Digest>,
        attempt: crate::recovery::checkpoint::batch::Attempt,
    ) -> io::Result<(
        Result<(), super::super::ReceivePushError>,
        io::Result<Pushed>,
    )> {
        let (mut agent_input, mut sender_output) = io::pipe()?;
        let (mut sender_input, mut agent_output) = io::pipe()?;
        Ok(std::thread::scope(|scope| {
            let sender = scope.spawn(move || {
                let push = crate::push_binding::initiate(
                    attempt,
                    principals,
                    b"D:/source",
                    &mut sender_input,
                    &mut sender_output,
                )?;
                let sent = source
                    .offer_push(attempt, &mut sender_input, &mut sender_output)
                    .map(|held| held.serve_over_stdio(&mut sender_input, &mut sender_output));
                Ok((push, sent))
            });
            let received = destination.receive_over_stdio(
                expected,
                attempt,
                &mut agent_input,
                &mut agent_output,
            );
            drop((agent_input, agent_output));
            (received, sender.join().unwrap())
        }))
    }

    fn names(directory: &Path) -> io::Result<Vec<String>> {
        let mut names = fs::read_dir(directory)?
            .map(|entry| Ok(entry?.file_name().into_string().unwrap()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    #[test]
    fn agent_publishes_a_new_push_under_the_parent_it_names() -> io::Result<()> {
        use super::super::{LockedReceiverParent, ProfilePath};
        use crate::{
            account_format::Access,
            manifest::Manifest,
            push_binding::Principals,
            recovery::{checkpoint::batch::Attempt, reconcile::Action},
            sender::windows::RootedSource,
        };

        let scratch = Scratch::new("agent-push");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let agent = path.join(".xfer-agent");
        let root = agent.join("root");
        let inner = root.join("in");
        let deep = inner.join("deep");
        for directory in [&inner, &deep] {
            fs::create_dir(directory)?;
            set_acl(directory, "");
        }
        let (account, chain) = open_test_agent(path)?;
        let local = scratch.open();
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let digest = *blake3::hash(b"contents").as_bytes();
        let mut parents = Vec::new();
        for (job, name, expected, above, parent) in [
            (1, "new", None, &agent, "root"),
            (2, "in/new", Some(digest), &root, "in"),
            (3, "in/deep/new", None, &inner, "deep"),
        ] {
            let attempt = Attempt { job, nonce: 7 };
            let destination = chain.open_push_root(&account)?.unwrap().destination(name)?;
            let named = *destination.parent_id();
            let source = RootedSource::plan(local.as_handle(), "dir/file.txt", None).unwrap();
            let planned = source.canonical().to_vec();
            let (received, sent) =
                push_to_agent(destination, source, principals, expected, attempt)?;
            received.unwrap();
            let (push, sent) = sent?;
            sent.unwrap().unwrap();
            assert_eq!(push.parent, named, "{name}");
            assert_eq!(fs::read(root.join(name))?, b"contents", "{name}");

            let manifest = Manifest::parse(&planned, expected.as_ref()).unwrap();
            let saved = push.binding(job, principals, name, &manifest, expected);
            let above = open_with(above, DIRECTORY_ACCESS)?;
            let held = LockedReceiverParent::open(above.as_handle(), parent, &account)?;
            assert_eq!(
                held.query_publication(&saved).unwrap(),
                Action::Completed,
                "{name}"
            );
            parents.push(named);
        }
        parents.sort();
        parents.dedup();
        assert_eq!(parents.len(), 3);
        assert_eq!(names(&root)?, [".lucifer", "in", "new"]);
        assert_eq!(names(&inner)?, [".lucifer", "deep", "new"]);
        assert_eq!(names(&deep)?, [".lucifer", "new"]);
        Ok(())
    }

    #[test]
    fn agent_refuses_a_push_before_it_may_start() -> io::Result<()> {
        use super::super::{ProfilePath, ReceivePushError};
        use crate::{
            account_format::Access,
            layout::{Layout, MAX_SIZE},
            manifest::{self, Manifest, wire},
            push_binding::{self, Principals},
            recovery::checkpoint::{batch::Attempt, confirmation},
            sender::{OfferError, windows::RootedSource},
        };

        /// Run the check once the agent waits for STRT 3, then end the input.
        struct AtStart<F>(Option<F>);
        impl<F: FnOnce() -> io::Result<()>> Read for AtStart<F> {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.0.take().map_or(Ok(()), |check| check()).map(|()| 0)
            }
        }

        let scratch = Scratch::new("agent-push-refusal");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::ReadCreate), || Ok(()))?
            .ids;
        let agent = path.join(".xfer-agent");
        let root = agent.join("root");
        let taken = root.join("taken");
        fs::write(&taken, b"kept")?;
        set_acl(&taken, "");
        let shared = root.join("shared");
        fs::create_dir(&shared)?;
        set_acl(&shared, "(A;;FR;;;BU)");
        let (account, chain) = open_test_agent(path)?;
        let open = |name: &'static str| {
            chain
                .open_push_root(&account)
                .unwrap()
                .unwrap()
                .destination(name)
        };
        let kind = |name| open(name).err().map(|error| error.kind());

        let policy = agent.join("access");
        fs::write(&policy, b"read\n")?;
        assert!(chain.open_push_root(&account)?.is_none());
        fs::write(&policy, b"read-create\n")?;
        assert_eq!(kind("missing/new"), Some(io::ErrorKind::NotFound));
        assert_eq!(kind(r"in\new"), Some(io::ErrorKind::InvalidInput));
        assert_eq!(kind("shared/new"), Some(io::ErrorKind::PermissionDenied));

        let attempt = Attempt { job: 3, nonce: 7 };
        let own = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let swapped = Principals {
            initiator: &ids.agent,
            agent: &ids.initiator,
        };
        let srce = |principals| {
            let mut frame = Vec::new();
            let unanswered = push_binding::initiate(
                attempt,
                principals,
                b"D:/source",
                &mut io::empty(),
                &mut frame,
            );
            assert_eq!(
                unanswered.err().map(|error| error.kind()),
                Some(io::ErrorKind::UnexpectedEof)
            );
            frame
        };
        let mut output = Vec::new();
        let refused = open("new")?.receive_over_stdio(
            None,
            attempt,
            &mut srce(swapped).as_slice(),
            &mut output,
        );
        assert!(
            matches!(refused, Err(ReceivePushError::Binding(error)) if error.kind() == io::ErrorKind::InvalidData)
        );
        assert!(output.is_empty());

        let local = scratch.open();
        let plan_source = || RootedSource::plan(local.as_handle(), "dir/file.txt", None).unwrap();
        let planned = plan_source().canonical().to_vec();
        let manifest = Manifest::parse(&planned, None).unwrap();
        let mut input = srce(own);
        wire::write(&mut input, attempt, 2, &manifest)?;
        let refused = open("new")?.receive_over_stdio(
            Some([9; 32]),
            attempt,
            &mut input.as_slice(),
            &mut io::sink(),
        );
        assert!(matches!(
            refused,
            Err(ReceivePushError::Manifest(wire::ReadError::Manifest(_)))
        ));
        assert_eq!(names(&root)?, ["shared", "taken"]);

        let refuse = |name: &'static str, kind| -> io::Result<()> {
            let rival = Attempt { job: 4, nonce: 7 };
            let (received, sent) = push_to_agent(open(name)?, plan_source(), own, None, rival)?;
            assert!(
                matches!(received, Err(ReceivePushError::Refused(error)) if error.kind() == kind)
            );
            assert!(
                matches!(sent?.1, Err(OfferError::Refused(error)) if error.kind() == io::ErrorKind::AlreadyExists)
            );
            Ok(())
        };
        // The agent holds the parent lock from its answer until the attempt ends.
        let mut output = Vec::new();
        let unstarted = open("new")?.receive_over_stdio(
            None,
            attempt,
            &mut input
                .as_slice()
                .chain(AtStart(Some(|| refuse("new", io::ErrorKind::WouldBlock)))),
            &mut output,
        );
        assert!(
            matches!(unstarted, Err(ReceivePushError::Start(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
        );
        let mut held = Vec::new();
        confirmation::write_held(&mut held, attempt, 2, manifest.id())?;
        assert!(output.ends_with(&held));

        refuse("taken", io::ErrorKind::AlreadyExists)?;
        assert_eq!(fs::read(&taken)?, b"kept");

        let layout = Layout::new(MAX_SIZE).unwrap();
        let chunks = vec![[7; 32]; layout.count() as usize];
        let large = manifest::encode(layout, &[7; 32], &chunks).unwrap();
        let large = Manifest::parse(&large, None).unwrap();
        let mut input = srce(own);
        wire::write(&mut input, attempt, 2, &large)?;
        let mut output = Vec::new();
        let refused =
            open("new")?.receive_over_stdio(None, attempt, &mut input.as_slice(), &mut output);
        assert!(
            matches!(refused, Err(ReceivePushError::Refused(error)) if error.kind() == io::ErrorKind::StorageFull)
        );
        let mut full = Vec::new();
        let kind = io::ErrorKind::StorageFull;
        confirmation::write_refusal(&mut full, attempt, 2, large.id(), kind)?;
        assert!(!full.is_empty() && output.ends_with(&full));
        assert_eq!(names(&root)?, [".lucifer", "shared", "taken"]);
        assert_eq!(names(&root.join(".lucifer"))?, ["lock"]);
        Ok(())
    }

    #[test]
    fn agent_answers_a_push_query_and_resumes_only_a_staged_push() -> io::Result<()> {
        use super::super::{LockedReceiverParent, ProfilePath, QueryPushError, ReceivePushError};
        use crate::{
            account_format::Access,
            manifest::{Manifest, wire},
            push_binding::{self, Principals, PushBinding},
            recovery::{
                checkpoint::{
                    batch::{Attempt, Error, ReceiveError},
                    confirmation::{self, QueryResult},
                    publication,
                },
                journal::header,
            },
            sender::windows::RootedSource,
        };

        let scratch = Scratch::new("agent-push-query");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let root = path.join(".xfer-agent").join("root");
        let (account, chain) = open_test_agent(path)?;
        let local = scratch.open();
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let budget = RequestBudget::default();
        let open = |name: &'static str| {
            chain
                .open_push_root(&account)
                .unwrap()
                .unwrap()
                .destination(name)
                .map(|d| d.with_request_budget(budget.clone()))
        };
        let plan_source = || RootedSource::plan(local.as_handle(), "dir/file.txt", None).unwrap();
        let digest = *blake3::hash(b"contents").as_bytes();
        assert!(names(&root)?.is_empty());

        for (job, name, expected) in [(1, "new", None), (2, "hashed", Some(digest))] {
            let planned = plan_source().canonical().to_vec();
            let manifest = Manifest::parse(&planned, expected.as_ref()).unwrap();
            let push = PushBinding {
                source: push_binding::source_id(b"D:/source"),
                parent: *open(name)?.parent_id(),
            };
            let saved = header::encode(
                &push.binding(job, principals, name, &manifest, expected),
                &planned,
            )?;
            let plan = header::decode(&saved)?;
            let request = |attempt| -> io::Result<Vec<u8>> {
                let mut frames = Vec::new();
                let unanswered = push_binding::initiate(
                    attempt,
                    principals,
                    b"D:/source",
                    &mut io::empty(),
                    &mut frames,
                );
                assert!(unanswered.is_err());
                wire::write(&mut frames, attempt, 2, &manifest)?;
                Ok(frames)
            };
            let ask = |nonce| -> io::Result<_> {
                let attempt = Attempt { job, nonce };
                let mut output = Vec::new();
                let served = open(name)?.answer_query_over_stdio(
                    expected,
                    attempt,
                    &mut request(attempt)?.as_slice(),
                    &mut output,
                );
                let answer = push_binding::query_saved_push(
                    attempt,
                    &plan,
                    &mut output.as_slice(),
                    &mut io::sink(),
                );
                Ok((served, answer))
            };

            let journal = root.join(".lucifer").join(format!("job-{job:032x}"));
            let before = names(&root)?;
            let (served, answer) = ask(5)?;
            assert!(matches!(
                served,
                Err(QueryPushError::Query(publication::Error::Unknown(e)))
                    if e.kind() == io::ErrorKind::NotFound
            ));
            assert!(answer.is_err());
            assert_eq!(names(&root)?, before, "{name}");
            assert!(!journal.try_exists()?, "{name}");

            let start = Attempt { job, nonce: 6 };
            let mut input = request(start)?;
            confirmation::write_start(&mut input, start, 3, manifest.id())?;
            let (_scratch, anchor) =
                new_receiver_fixture(&format!("push-budget-{name}"), &account)?;
            let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
            let encoded = eight_chunk_manifest();
            let busy = occupy_request_slots(&held, &encoded, budget.clone())?;
            let mut output = Vec::new();
            let stopped =
                open(name)?.receive_over_stdio(expected, start, &mut input.as_slice(), &mut output);
            assert!(matches!(
                stopped,
                Err(ReceivePushError::Receive(ReceiveError::Batch(Error::Full)))
            ));
            let mut reply = output.as_slice();
            push_binding::initiate(start, principals, b"D:/source", &mut reply, &mut io::sink())?;
            assert!(matches!(
                confirmation::read_answer(&mut reply, start, 2, manifest.id())?,
                confirmation::Answer::Held
            ));
            assert!(reply.is_empty());
            let staged = fs::read(&journal)?;
            let (served, answer) = ask(7)?;
            served.unwrap();
            assert_eq!(answer?, QueryResult::Staging, "{name}");
            assert_eq!(fs::read(&journal)?, staged, "{name}");
            assert!(!root.join(name).try_exists()?);

            let blocked = Attempt { job, nonce: 8 };
            let mut input = request(blocked)?;
            confirmation::write_start(&mut input, blocked, 4, manifest.id())?;
            output.clear();
            let stopped = open(name)?.answer_query_over_stdio(
                expected,
                blocked,
                &mut input.as_slice(),
                &mut output,
            );
            assert!(matches!(
                stopped,
                Err(QueryPushError::Receive(ReceiveError::Batch(Error::Full)))
            ));
            let mut reply = output.as_slice();
            assert_eq!(
                push_binding::query_saved_push(blocked, &plan, &mut reply, &mut io::sink())?,
                QueryResult::Staging
            );
            assert_eq!(
                confirmation::read_result(&mut reply, blocked, 4, &manifest)?,
                QueryResult::Staging
            );
            assert!(reply.is_empty());
            assert!(!root.join(name).try_exists()?);
            drop(busy);

            let resume = Attempt { job, nonce: 9 };
            let (mut agent_input, mut sender_output) = io::pipe()?;
            let (mut sender_input, mut agent_output) = io::pipe()?;
            let source = plan_source();
            let (served, sent) = std::thread::scope(|scope| {
                let plan = &plan;
                let sender = scope.spawn(move || {
                    let answer = push_binding::query_saved_push(
                        resume,
                        plan,
                        &mut sender_input,
                        &mut sender_output,
                    )?;
                    assert_eq!(answer, QueryResult::Staging);
                    Ok::<_, io::Error>(RootedSource::resume_staged_push(
                        resume,
                        &plan.manifest,
                        &mut sender_input,
                        &mut sender_output,
                        || Ok(source),
                    ))
                });
                let served = open(name).map(|destination| {
                    destination.answer_query_over_stdio(
                        expected,
                        resume,
                        &mut agent_input,
                        &mut agent_output,
                    )
                });
                drop((agent_input, agent_output));
                (served, sender.join().unwrap())
            });
            served?.unwrap();
            sent?.unwrap();
            assert_eq!(fs::read(root.join(name))?, b"contents", "{name}");

            let published = fs::read(&journal)?;
            let (served, answer) = ask(10)?;
            served.unwrap();
            assert_eq!(answer?, QueryResult::Receipt, "{name}");
            assert_eq!(fs::read(&journal)?, published, "{name}");

            let set_modified = |time| {
                OpenOptions::new()
                    .write(true)
                    .open(&journal)?
                    .set_modified(time)
            };
            let written = fs::metadata(&journal)?.modified()?;
            set_modified(written - std::time::Duration::from_secs(8 * 24 * 3600))?;
            let (served, answer) = ask(11)?;
            assert!(matches!(
                served,
                Err(QueryPushError::Query(publication::Error::Unknown(e)))
                    if e.kind() == io::ErrorKind::InvalidData
            ));
            assert!(answer.is_err());
            set_modified(written)?;

            OpenOptions::new()
                .write(true)
                .open(root.join(name))?
                .write_all(b"CONTENTS")?;
            let (served, answer) = ask(12)?;
            assert!(matches!(
                served,
                Err(QueryPushError::Query(publication::Error::Verification(_)))
            ));
            assert!(answer.is_err());
            assert_eq!(fs::read(&journal)?, published, "{name}");
        }
        assert_eq!(names(&root)?, [".lucifer", "hashed", "new"]);
        Ok(())
    }

    #[test]
    fn agent_waits_while_the_sender_of_a_resumed_push_plans_its_source() -> io::Result<()> {
        use super::super::{ProfilePath, ReceivePushError};
        use crate::{
            account_format::Access,
            control::{self, progress, serve_with_short_transfer},
            job_format::Retry,
            manifest::{Manifest, wire},
            push_binding::{self, Principals, PushBinding},
            recovery::{
                checkpoint::{
                    batch::Attempt,
                    confirmation::{self, QueryResult},
                },
                journal::header,
            },
            sender::windows::RootedSource,
        };
        use std::{sync::mpsc, thread, time::Duration};

        // Long enough that only the sender's planning can outlast it.
        const LIMIT: Duration = Duration::from_secs(5);
        const PLANNING: Duration = Duration::from_secs(6);
        const WATCHDOG: Duration = Duration::from_secs(30);

        let scratch = Scratch::new("agent-push-source-wait");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let root = path.join(".xfer-agent").join("root");
        let local = scratch.open();
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let plan_source = || RootedSource::plan(local.as_handle(), "dir/file.txt", None).unwrap();
        let planned = plan_source().canonical().to_vec();
        let manifest = Manifest::parse(&planned, None).unwrap();

        // A new push stops after STRT 3 and leaves a staged job.
        let saved = {
            let (account, chain) = open_test_agent(path)?;
            let open = || {
                chain
                    .open_push_root(&account)
                    .unwrap()
                    .unwrap()
                    .destination("new")
            };
            let push = PushBinding {
                source: push_binding::source_id(b"D:/source"),
                parent: *open()?.parent_id(),
            };
            let start = Attempt { job: 1, nonce: 6 };
            let mut input = Vec::new();
            let unanswered = push_binding::initiate(
                start,
                principals,
                b"D:/source",
                &mut io::empty(),
                &mut input,
            );
            assert!(unanswered.is_err());
            wire::write(&mut input, start, 2, &manifest)?;
            confirmation::write_start(&mut input, start, 3, manifest.id())?;
            let stopped =
                open()?.receive_over_stdio(None, start, &mut input.as_slice(), &mut io::sink());
            assert!(matches!(stopped, Err(ReceivePushError::Receive(_))));
            header::encode(
                &push.binding(1, principals, "new", &manifest, None),
                &planned,
            )?
        };
        let plan = header::decode(&saved)?;
        assert!(!root.join("new").try_exists()?);

        let resume = Attempt { job: 1, nonce: 8 };
        let (agent_input, mut sender_output) = io::pipe()?;
        let (mut sender_input, agent_output) = io::pipe()?;
        let profile = path.to_path_buf();
        let (send, recv) = mpsc::channel();
        thread::spawn(move || {
            let open = || open_test_profile(&profile);
            send.send(serve_with_short_transfer(
                agent_input,
                agent_output,
                open,
                LIMIT,
                WATCHDOG,
            ))
        });

        let source = plan_source();
        progress::start(
            &mut sender_input,
            &mut sender_output,
            progress::Transfer::push(None),
        )?;
        let mut replies = Decoded(sender_input, progress::Decoder::new(resume));
        control::initiate_push(
            &mut replies,
            &mut sender_output,
            resume,
            Retry::Query,
            "new",
            None,
        )?;
        let answer =
            push_binding::query_saved_push(resume, &plan, &mut replies, &mut sender_output)?;
        assert_eq!(answer, QueryResult::Staging);
        // After STAG 4 the sender sends nothing for longer than the transfer
        // limit, as it does while it hashes a large source.
        RootedSource::resume_staged_push(
            resume,
            &plan.manifest,
            &mut replies,
            &mut sender_output,
            || {
                thread::sleep(PLANNING);
                Ok(source)
            },
        )
        .unwrap();
        drop(sender_output);
        recv.recv_timeout(WATCHDOG)
            .expect("the agent kept waiting after DONE")
            .unwrap();
        assert_eq!(fs::read(root.join("new"))?, b"contents");
        Ok(())
    }

    #[test]
    fn agent_refuses_a_push_request_with_the_status_the_sender_reads() -> io::Result<()> {
        use super::super::{ProfilePath, QueryPushError, ReceivePushError};
        use crate::{
            account_format::Access, control::AgentError, recovery::checkpoint::batch::Attempt,
        };

        let scratch = Scratch::new("agent-push-request");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        ProfilePath::open_path(path).unwrap().configure(
            &Account::current()?,
            Some(Access::Read),
            || Ok(()),
        )?;
        let agent = path.join(".xfer-agent");
        let root = agent.join("root");
        let shared = root.join("shared");
        fs::create_dir(&shared)?;
        set_acl(&shared, "(A;;FR;;;BU)");

        let attempt = Attempt { job: 1, nonce: 2 };
        let outer = b"\0\0\0\x06XFER\x02\x15";
        let inner = b"\0\0\0\x06XFER\x02\x05";
        let mut id = attempt.job.to_be_bytes().to_vec();
        id.extend(attempt.nonce.to_be_bytes());
        id.extend(1u64.to_be_bytes());
        let serve = |operation: u8, name: &str| -> io::Result<_> {
            let body = [&id[..], &[operation], name.as_bytes()].concat();
            let size = (body.len() as u32).to_be_bytes();
            let exchange = [outer.as_slice(), inner, &size, &body].concat();
            let mut recorded = Vec::new();
            let result = crate::control::serve_from(exchange.as_slice(), &mut recorded, || {
                open_test_profile(path)
            });
            let mut records = recorded.strip_prefix(outer).unwrap();
            let mut decoder = crate::control::progress::Decoder::new(attempt);
            let mut decoded = Vec::new();
            while !records.is_empty() {
                let mut buf = [0; 256];
                let n = decoder.read(&mut records, &mut buf, || panic!("work record"))?;
                assert_ne!(n, 0);
                decoded.extend_from_slice(&buf[..n]);
            }
            assert!(decoder.at_boundary());
            Ok((result, decoded))
        };
        let status = |code: u8| [inner.as_slice(), &41u32.to_be_bytes(), &id, &[code]].concat();
        let prepare =
            |result, kind| matches!(result, Err(AgentError::Prepare(e)) if e.kind() == kind);

        for operation in [1, 3] {
            let (denied, bytes) = serve(operation, "new")?;
            assert!(matches!(denied, Err(AgentError::Denied)), "{operation}");
            assert_eq!(bytes, inner, "{operation}");
        }
        fs::write(agent.join("access"), b"create\n")?;
        for operation in [1, 3] {
            let (missing, bytes) = serve(operation, "missing/new")?;
            assert!(prepare(missing, io::ErrorKind::NotFound), "{operation}");
            assert_eq!(bytes, status(12), "{operation}");
            let (unsafe_parent, bytes) = serve(operation, "shared/new")?;
            assert!(
                prepare(unsafe_parent, io::ErrorKind::PermissionDenied),
                "{operation}"
            );
            assert_eq!(bytes, inner, "{operation}");
        }
        set_acl(&root, "(A;;FR;;;BU)");
        let (invalid, bytes) = serve(1, "new")?;
        assert!(prepare(invalid, io::ErrorKind::PermissionDenied));
        assert_eq!(bytes, status(11));
        set_acl(&root, "");

        let (pull, bytes) = serve(2, "new")?;
        pull.unwrap();
        assert_eq!(bytes, status(8));
        let (received, bytes) = serve(1, "new")?;
        assert!(matches!(
            received,
            Err(AgentError::Push(ReceivePushError::Binding(_)))
        ));
        assert_eq!(bytes, status(0));
        let (queried, bytes) = serve(3, "new")?;
        assert!(matches!(
            queried,
            Err(AgentError::Query(QueryPushError::Binding(_)))
        ));
        assert_eq!(bytes, status(0));
        assert_eq!(names(&root)?, ["shared"]);
        Ok(())
    }

    #[test]
    fn agent_checks_manifest_2_against_the_hash_in_the_push_request() -> io::Result<()> {
        use super::super::{ProfilePath, QueryPushError, ReceivePushError};
        use crate::{
            account_format::Access,
            control::{AgentError, serve_from},
            manifest::{Manifest, wire},
            push_binding::{self, Principals},
            recovery::checkpoint::{batch::Attempt, publication},
            sender::windows::RootedSource,
        };

        let scratch = Scratch::new("agent-push-hash");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let root = path.join(".xfer-agent").join("root");
        let local = scratch.open();
        let planned = RootedSource::plan(local.as_handle(), "dir/file.txt", None)
            .unwrap()
            .canonical()
            .to_vec();
        let manifest = Manifest::parse(&planned, None).unwrap();
        let attempt = Attempt { job: 1, nonce: 2 };
        let serve = |operation: u8, expected: [u8; 32]| -> io::Result<_> {
            let mut request = attempt.job.to_be_bytes().to_vec();
            request.extend(attempt.nonce.to_be_bytes());
            request.extend(1u64.to_be_bytes());
            request.push(operation);
            request.extend(expected);
            request.extend(b"new");
            let mut input = b"\0\0\0\x06XFER\x02\x35\0\0\0\x06XFER\x02\x25".to_vec();
            input.extend((request.len() as u32).to_be_bytes());
            input.extend(request);
            let unanswered = push_binding::initiate(
                attempt,
                Principals {
                    initiator: &ids.initiator,
                    agent: &ids.agent,
                },
                b"D:/source",
                &mut io::empty(),
                &mut input,
            );
            assert!(unanswered.is_err());
            wire::write(&mut input, attempt, 2, &manifest)?;
            Ok(serve_from(input.as_slice(), io::sink(), || {
                open_test_profile(path)
            }))
        };
        let digest = *blake3::hash(b"contents").as_bytes();

        assert!(matches!(
            serve(1, [9; 32])?,
            Err(AgentError::Push(ReceivePushError::Manifest(
                wire::ReadError::Manifest(_)
            )))
        ));
        assert!(matches!(
            serve(1, digest)?,
            Err(AgentError::Push(ReceivePushError::Start(e)))
                if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            serve(3, [9; 32])?,
            Err(AgentError::Query(QueryPushError::Manifest(
                wire::ReadError::Manifest(_)
            )))
        ));
        assert!(matches!(
            serve(3, digest)?,
            Err(AgentError::Query(QueryPushError::Query(publication::Error::Unknown(e))))
                if e.kind() == io::ErrorKind::NotFound
        ));
        assert_eq!(names(&root)?, [".lucifer"]);
        assert_eq!(names(&root.join(".lucifer"))?, ["lock"]);
        Ok(())
    }

    #[test]
    fn push_and_its_result_query_complete_over_agent_pipes() -> io::Result<()> {
        use super::super::{ProfilePath, TransferPushError};
        use crate::{
            account_format::Access,
            job_format::{Retry, WindowsPushSource},
            push_binding::Principals,
            ssh::{PushStatus, with_peer},
        };

        let account = Account::current()?;
        let scratch = Scratch::new("pipe-push");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        drop(super::create_metadata_directory(
            scratch.open().as_handle(),
            &account,
        )?);
        fs::rename(path.join(".lucifer"), path.join(".xfer"))?;
        let chain = ProfilePath::open_path(path)
            .unwrap()
            .open_index(&account)
            .unwrap();
        let source = WindowsPushSource::resolve(r"dir\file.txt".as_ref(), path.as_os_str())?;

        let remote_scratch = Scratch::new("pipe-push-agent");
        let canonical = remote_scratch.0.canonicalize()?;
        let profile = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(profile)
            .unwrap()
            .configure(&account, Some(Access::Create), || Ok(()))?
            .ids;
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let root = profile.join(".xfer-agent").join("root");
        let mode = format!("push-agent={}", profile.display());
        let digest = *blake3::hash(b"contents").as_bytes();

        for (remote, expected) in [("new", None), ("hashed", Some(digest))] {
            let open = || {
                chain
                    .open_push(&account, &source, "host", remote, expected, principals)
                    .unwrap()
            };
            let start = || {
                let (job, retry) = open();
                assert_eq!(retry, Retry::Transfer, "{remote}");
                let prepared = job
                    .prepare_push(&source, "host", principals, remote, expected)
                    .unwrap();
                with_peer(&mode, |child, greeting| {
                    prepared.transfer_over_child(child, greeting)
                })
            };
            fs::write(root.join(remote), b"kept")?;
            for _ in 0..2 {
                assert!(
                    matches!(start(), Err(TransferPushError::Refused(e)) if e.kind() == io::ErrorKind::AlreadyExists),
                    "{remote}"
                );
            }
            assert_eq!(fs::read(root.join(remote))?, b"kept", "{remote}");
            fs::remove_file(root.join(remote))?;
            let (pending, status) = start().unwrap();
            assert!(
                matches!(status, PushStatus::Complete(Ok(()))),
                "{remote}: {status:?}"
            );
            drop(pending);
            assert_eq!(fs::read(root.join(remote))?, b"contents", "{remote}");

            let (job, retry) = open();
            assert_eq!(retry, Retry::Query, "{remote}");
            let started = job.started_push(&source, "host", principals, remote, expected)?;
            let status = with_peer(&mode, |child, greeting| {
                started.resume_over_child(child, greeting, || panic!("staged after a receipt"))
            })?;
            assert!(
                matches!(status, PushStatus::Complete(Ok(()))),
                "{remote}: {status:?}"
            );
        }
        assert_eq!(names(&root)?, [".lucifer", "hashed", "new"]);
        Ok(())
    }

    #[test]
    fn agent_reports_work_before_each_result_of_verifying_a_push() -> io::Result<()> {
        use super::super::{ProfilePath, ReceivePushError};
        use crate::{
            account_format::Access,
            control::{AgentError, progress::Decoder, serve_like_cli},
            manifest::{Manifest, wire},
            push_binding::{self, Principals},
            recovery::checkpoint::batch::Attempt,
            sender::windows::RootedSource,
        };

        let scratch = Scratch::new("agent-push-work");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let root = path.join(".xfer-agent").join("root");
        let local = scratch.open();
        let planned = RootedSource::plan(local.as_handle(), "dir/file.txt", None)
            .unwrap()
            .canonical()
            .to_vec();
        let manifest = Manifest::parse(&planned, None).unwrap();
        let digest = *blake3::hash(b"contents").as_bytes();
        let control = |attempt: Attempt, number: u64, tag: &[u8; 4], value: [u8; 32]| {
            let mut frame = 76u32.to_be_bytes().to_vec();
            frame.extend(attempt.job.to_be_bytes());
            frame.extend(attempt.nonce.to_be_bytes());
            frame.extend(number.to_be_bytes());
            frame.extend(tag);
            frame.extend(value);
            frame
        };
        let outer = b"\0\0\0\x06XFER\x02\x15";
        let wire_file = scratch.0.join("wire");
        let serve = |attempt: Attempt, operation: u8, name: &str, frames: &[&[u8]]| {
            let mut request = attempt.job.to_be_bytes().to_vec();
            request.extend(attempt.nonce.to_be_bytes());
            request.extend(1u64.to_be_bytes());
            request.push(operation);
            request.extend(name.as_bytes());
            let mut input = [outer.as_slice(), b"\0\0\0\x06XFER\x02\x05"].concat();
            input.extend((request.len() as u32).to_be_bytes());
            input.extend(request);
            let unanswered = push_binding::initiate(
                attempt,
                principals,
                b"D:/source",
                &mut io::empty(),
                &mut input,
            );
            assert!(unanswered.is_err());
            wire::write(&mut input, attempt, 2, &manifest)?;
            input.extend(frames.concat());

            let output = File::create(&wire_file)?;
            let result = serve_like_cli(io::Cursor::new(input), output, || open_test_profile(path));
            let recorded = fs::read(&wire_file)?;
            let mut records = recorded.strip_prefix(outer).unwrap();
            let mut decoder = Decoder::new(attempt);
            let mut work = Vec::new();
            let mut decoded = Vec::new();
            while !records.is_empty() {
                let mut buf = [0; 256];
                let n = decoder.read(&mut records, &mut buf, || work.push(decoded.len()))?;
                assert_ne!(n, 0);
                decoded.extend_from_slice(&buf[..n]);
            }
            assert!(decoder.at_boundary());
            let after_work = work
                .iter()
                .map(|&at| decoded[at..].to_vec())
                .collect::<Vec<_>>();
            Ok::<_, io::Error>((result, after_work))
        };
        let chunk = |attempt: Attempt| {
            let mut reply = attempt.job.to_be_bytes().to_vec();
            reply.extend(attempt.nonce.to_be_bytes());
            reply.extend(1u64.to_be_bytes());
            reply.extend(0u32.to_be_bytes());
            reply.extend(8u32.to_be_bytes());
            reply.extend(b"contents");
            reply
        };
        let start = |attempt, number| control(attempt, number, b"STRT", manifest.id());
        let confirm = |attempt, number| control(attempt, number, b"CONF", manifest.id());
        let done = |attempt, number| control(attempt, number, b"DONE", digest);

        let new = Attempt { job: 1, nonce: 2 };
        let (received, after_work): (_, Vec<Vec<u8>>) = serve(
            new,
            1,
            "new",
            &[&start(new, 3), &chunk(new), &confirm(new, 4)],
        )?;
        received.unwrap();
        assert_eq!(after_work, [done(new, 4)]);
        assert_eq!(fs::read(root.join("new"))?, b"contents");

        let query = Attempt { job: 1, nonce: 3 };
        let (answered, after_work) = serve(query, 3, "new", &[])?;
        answered.unwrap();
        assert_eq!(after_work, [done(query, 3)]);

        let stopped = Attempt { job: 2, nonce: 4 };
        let (received, after_work) =
            serve(stopped, 1, "staged", &[&start(stopped, 3), &chunk(stopped)])?;
        assert!(matches!(
            received,
            Err(AgentError::Push(ReceivePushError::Commit(_)))
        ));
        assert!(after_work.is_empty());
        assert!(!root.join("staged").try_exists()?);

        let resume = Attempt { job: 2, nonce: 5 };
        let (resumed, after_work) = serve(
            resume,
            3,
            "staged",
            &[&start(resume, 4), &confirm(resume, 5)],
        )?;
        resumed.unwrap();
        let staged = control(resume, 4, b"STAG", manifest.id());
        assert!(after_work[0].starts_with(&staged));
        assert!(after_work[0].ends_with(&done(resume, 5)));
        assert!(after_work[1..].iter().all(|rest| *rest == done(resume, 5)));
        assert_eq!(fs::read(root.join("staged"))?, b"contents");
        Ok(())
    }

    #[test]
    fn agent_gives_up_on_a_sender_that_stops_reading_work_records() -> io::Result<()> {
        use super::super::{ProfilePath, QueryPushError};
        use crate::{
            account_format::Access,
            control::{AgentError, serve_with_short_transfer},
            manifest::{Manifest, wire},
            push_binding::{self, Principals},
            recovery::{
                checkpoint::{batch::Attempt, publication},
                readback,
            },
            sender::windows::RootedSource,
        };
        use std::{
            sync::mpsc,
            thread,
            time::{Duration, Instant},
        };

        // Long enough that only the stalled write can outlast it.
        const LIMIT: Duration = Duration::from_secs(1);
        const WATCHDOG: Duration = Duration::from_secs(30);

        /// The agent's output when the sender stops reading and the pipe is
        /// full. A zero length introduces a work record, and that write blocks.
        struct StopsAtWork {
            length: Vec<u8>,
            data: usize,
            stopped: mpsc::Receiver<()>,
        }
        impl Write for StopsAtWork {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                for &byte in bytes {
                    if self.data != 0 {
                        self.data -= 1;
                        continue;
                    }
                    self.length.push(byte);
                    if let Ok(length) = <[u8; 4]>::try_from(&self.length[..]) {
                        self.length.clear();
                        self.data = u32::from_be_bytes(length) as usize;
                        if self.data == 0 {
                            let _ = self.stopped.recv();
                            return Err(io::ErrorKind::BrokenPipe.into());
                        }
                    }
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let scratch = Scratch::new("agent-push-work-stall");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let root = path.join(".xfer-agent").join("root");
        let local = scratch.open();
        let source = RootedSource::plan(local.as_handle(), "dir/file.txt", None).unwrap();
        let planned = source.canonical().to_vec();
        {
            let (account, chain) = open_test_agent(path)?;
            let destination = chain
                .open_push_root(&account)?
                .unwrap()
                .destination("new")?;
            let new = Attempt { job: 1, nonce: 2 };
            let (received, sent) = push_to_agent(destination, source, principals, None, new)?;
            received.unwrap();
            sent?.1.unwrap().unwrap();
        }

        // A result query makes the agent read the published file again. Its
        // first work record comes before DONE 3.
        let query = Attempt { job: 1, nonce: 3 };
        let mut request = query.job.to_be_bytes().to_vec();
        request.extend(query.nonce.to_be_bytes());
        request.extend(1u64.to_be_bytes());
        request.push(3);
        request.extend(b"new");
        let mut input = b"\0\0\0\x06XFER\x02\x15\0\0\0\x06XFER\x02\x05".to_vec();
        input.extend((request.len() as u32).to_be_bytes());
        input.extend(request);
        let unanswered = push_binding::initiate(
            query,
            principals,
            b"D:/source",
            &mut io::empty(),
            &mut input,
        );
        assert!(unanswered.is_err());
        wire::write(
            &mut input,
            query,
            2,
            &Manifest::parse(&planned, None).unwrap(),
        )?;

        let (resume, stopped) = mpsc::channel();
        let output = StopsAtWork {
            length: Vec::new(),
            data: 0,
            stopped,
        };
        let profile = path.to_path_buf();
        let (send, recv) = mpsc::channel();
        let started = Instant::now();
        thread::spawn(move || {
            let open = || open_test_profile(&profile);
            send.send(serve_with_short_transfer(
                io::Cursor::new(input),
                output,
                open,
                LIMIT,
                Duration::ZERO,
            ))
        });
        let error = recv
            .recv_timeout(WATCHDOG)
            .expect("the agent kept writing to a sender that stopped reading")
            .unwrap_err();
        assert!(started.elapsed() >= LIMIT, "{error:?}");
        drop(resume);
        assert!(
            matches!(
                &error,
                AgentError::Query(QueryPushError::Query(publication::Error::Verification(
                    readback::Error::Io(e)
                ))) if e.kind() == io::ErrorKind::TimedOut
                    && e.to_string() == "transfer progress timeout after 120s"
            ),
            "{error:?}"
        );
        assert_eq!(fs::read(root.join("new"))?, b"contents");
        Ok(())
    }

    #[test]
    fn agent_gives_up_on_a_sender_that_stalls_at_any_point_of_a_push() -> io::Result<()> {
        use super::super::{ProfilePath, QueryPushError, ReceivePushError};
        use crate::{
            account_format::Access,
            control::{AgentError, serve_from, serve_with_short_stage},
            manifest::{Manifest, wire},
            push_binding::{self, Principals},
            recovery::checkpoint::{
                SourceConfirmation,
                batch::{Attempt, ReceiveError},
                confirmation,
                publication::StdioError,
            },
            sender::windows::RootedSource,
            ssh::Stage,
        };
        use std::{
            sync::mpsc,
            thread,
            time::{Duration, Instant},
        };

        // Long enough that only the stalled read can outlast it.
        const LIMIT: Duration = Duration::from_secs(1);
        const WATCHDOG: Duration = Duration::from_secs(30);

        #[derive(Debug, PartialEq)]
        enum Deadline {
            Transfer,
            Source,
        }

        fn wait(error: &AgentError) -> (&'static str, Deadline) {
            use AgentError::{Push, Query};
            let (frame, timeout) = match error {
                Push(ReceivePushError::Binding(e)) => ("SRCE", e),
                Push(ReceivePushError::Manifest(wire::ReadError::Io(e))) => ("manifest 2", e),
                Push(ReceivePushError::Start(e)) => ("STRT 3", e),
                Query(QueryPushError::Exchange(e)) => ("STRT 4", e),
                Push(ReceivePushError::Receive(ReceiveError::Transport(e)))
                | Query(QueryPushError::Receive(ReceiveError::Transport(e))) => ("chunk", e),
                Push(ReceivePushError::Commit(StdioError::Confirmation(e)))
                | Query(QueryPushError::Commit(StdioError::Confirmation(e))) => ("CONF", e),
                other => panic!("the agent was not waiting for the sender: {other:?}"),
            };
            assert_eq!(timeout.kind(), io::ErrorKind::TimedOut, "{error:?}");
            let stage = timeout.get_ref().map(|named| named.to_string());
            let deadline = match stage.as_deref() {
                Some("transfer progress timeout after 120s") => Deadline::Transfer,
                None => Deadline::Source,
                Some(other) => panic!("the wait for {frame} ended in another stage: {other}"),
            };
            (frame, deadline)
        }

        let scratch = Scratch::new("agent-push-stall");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&Account::current()?, Some(Access::Create), || Ok(()))?
            .ids;
        let principals = Principals {
            initiator: &ids.initiator,
            agent: &ids.agent,
        };
        let root = path.join(".xfer-agent").join("root");
        let local = scratch.open();
        let planned = RootedSource::plan(local.as_handle(), "dir/file.txt", None)
            .unwrap()
            .canonical()
            .to_vec();
        let manifest = Manifest::parse(&planned, None).unwrap();

        let begin = |attempt: Attempt, operation: u8, name: &str| {
            let mut request = attempt.job.to_be_bytes().to_vec();
            request.extend(attempt.nonce.to_be_bytes());
            request.extend(1u64.to_be_bytes());
            request.push(operation);
            request.extend(name.as_bytes());
            let mut sent = b"\0\0\0\x06XFER\x02\x15\0\0\0\x06XFER\x02\x05".to_vec();
            sent.extend((request.len() as u32).to_be_bytes());
            sent.extend(request);
            let source = sent.len();
            let unanswered = push_binding::initiate(
                attempt,
                principals,
                b"D:/source",
                &mut io::empty(),
                &mut sent,
            );
            assert!(unanswered.is_err());
            let manifest_2 = sent.len();
            wire::write(&mut sent, attempt, 2, &manifest)?;
            Ok::<_, io::Error>((sent, source, manifest_2))
        };
        let resume = |attempt: Attempt, name: &str| {
            let (mut sent, ..) = begin(attempt, 3, name)?;
            confirmation::write_start(&mut sent, attempt, 4, manifest.id())?;
            Ok::<_, io::Error>(sent)
        };
        let chunk = |attempt: Attempt| {
            let mut reply = attempt.job.to_be_bytes().to_vec();
            reply.extend(attempt.nonce.to_be_bytes());
            reply.extend(1u64.to_be_bytes());
            reply.extend(0u32.to_be_bytes());
            reply.extend(8u32.to_be_bytes());
            reply.extend(b"contents");
            reply
        };

        let stall = |sent: &[u8]| -> io::Result<_> {
            let (agent_input, mut sender_output) = io::pipe()?;
            let (mut sender_input, agent_output) = io::pipe()?;
            sender_output.write_all(sent)?;
            let profile = path.to_path_buf();
            let (send, recv) = mpsc::channel();
            let started = Instant::now();
            thread::spawn(move || {
                let open = || open_test_profile(&profile);
                send.send(serve_with_short_stage(
                    agent_input,
                    agent_output,
                    open,
                    Stage::Transfer,
                    LIMIT,
                ))
            });
            let error = recv
                .recv_timeout(WATCHDOG)
                .expect("the agent kept waiting for a stalled sender")
                .unwrap_err();
            assert!(started.elapsed() >= LIMIT, "{error:?}");
            let mut received = Vec::new();
            sender_input.read_to_end(&mut received)?;
            drop(sender_output);
            Ok((wait(&error), received))
        };
        let before_eof = |sent: &[u8]| {
            let mut received = Vec::new();
            let served = serve_from(sent, &mut received, || open_test_profile(path));
            (served, received)
        };

        let new = Attempt { job: 1, nonce: 2 };
        let (mut sent, source, manifest_2) = begin(new, 1, "new")?;
        for (end, frame) in [
            (source, "SRCE"),
            (manifest_2, "manifest 2"),
            (sent.len(), "STRT 3"),
        ] {
            let (waited, received) = stall(&sent[..end])?;
            assert_eq!(waited, (frame, Deadline::Transfer));
            let (served, expected) = before_eof(&sent[..end]);
            served.unwrap_err();
            assert_eq!(received, expected, "{frame}");
        }
        assert_eq!(names(&root)?, [".lucifer"]);
        assert_eq!(names(&root.join(".lucifer"))?, ["lock"]);

        confirmation::write_start(&mut sent, new, 3, manifest.id())?;
        assert_eq!(stall(&sent)?.0, ("chunk", Deadline::Transfer));

        let other = Attempt { job: 2, nonce: 2 };
        let (mut sent, ..) = begin(other, 1, "other")?;
        confirmation::write_start(&mut sent, other, 3, manifest.id())?;
        sent.extend(chunk(other));
        assert_eq!(stall(&sent)?.0, ("CONF", Deadline::Transfer));

        let (sent, ..) = begin(Attempt { nonce: 3, ..new }, 3, "new")?;
        let (waited, received) = stall(&sent)?;
        assert_eq!(waited, ("STRT 4", Deadline::Transfer));
        let (served, expected) = before_eof(&sent);
        served.unwrap();
        assert_eq!(received, expected);

        let sent = resume(Attempt { nonce: 4, ..new }, "new")?;
        assert_eq!(stall(&sent)?.0, ("chunk", Deadline::Source));

        let attempt = Attempt { nonce: 5, ..new };
        let mut sent = resume(attempt, "new")?;
        sent.extend(chunk(attempt));
        assert_eq!(stall(&sent)?.0, ("CONF", Deadline::Transfer));

        let sent = resume(Attempt { nonce: 3, ..other }, "other")?;
        assert_eq!(stall(&sent)?.0, ("CONF", Deadline::Source));

        for (attempt, name) in [
            (Attempt { nonce: 6, ..new }, "new"),
            (Attempt { nonce: 4, ..other }, "other"),
        ] {
            assert!(!root.join(name).try_exists()?, "{name}");
            let mut sent = resume(attempt, name)?;
            let confirmed = SourceConfirmation {
                attempt,
                manifest_id: manifest.id(),
            };
            confirmation::write(&mut sent, 5, confirmed)?;
            serve_from(sent.as_slice(), io::sink(), || open_test_profile(path)).unwrap();
            assert_eq!(fs::read(root.join(name))?, b"contents", "{name}");
        }
        Ok(())
    }

    #[test]
    fn inspect_wire_answers_one_exact_hello_from_the_profile() -> io::Result<()> {
        use super::super::ProfilePath;
        use crate::{account_format::Access, control::serve_from};

        const HELLO: &[u8] = b"\0\0\0\x06XFER\x01\x41";
        let scratch = Scratch::new("agent-inspect-wire");
        let canonical = scratch.0.canonicalize()?;
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current()?;
        let ids = ProfilePath::open_path(path)
            .unwrap()
            .configure(&account, Some(Access::ReadCreate), || Ok(()))?
            .ids;
        let data = path.join(".xfer-agent").join("root").join("data");
        fs::write(&data, b"abc")?;
        set_acl(&data, "");
        let serve = |input: &[u8]| {
            let mut output = Vec::new();
            let result = serve_from(input, &mut output, || open_test_profile(path))
                .map_err(crate::control::AgentError::into_exchange);
            (result, output)
        };
        let exchange = |direction: u8, size: &[u8], name: &str| {
            let mut body = b"nonce-0123456789".to_vec();
            body.push(direction);
            body.extend(ids.initiator);
            body.extend(ids.agent);
            body.extend(size);
            body.extend(name.as_bytes());
            let mut input = HELLO.to_vec();
            input.extend((body.len() as u32).to_be_bytes());
            input.extend(body);
            let (result, output) = serve(&input);
            result.map(|()| output)
        };
        let five = 5u64.to_be_bytes();

        assert_eq!(
            exchange(1, &five, "new")?,
            [HELLO, b"\0\0\0\x1anonce-0123456789\x01\0\0\0\0\0\0\0\0\x05"].concat()
        );
        assert_eq!(
            exchange(2, &[], "data")?,
            [HELLO, b"\0\0\0\x1anonce-0123456789\x02\0\0\0\0\0\0\0\0\x03"].concat()
        );
        assert_eq!(
            exchange(1, &five, "data")?,
            [HELLO, b"\0\0\0\x12nonce-0123456789\x01\x02"].concat()
        );

        let import = b"\0\0\0\x06XFER\x01\x09";
        let (result, output) = serve(import);
        result?;
        let pair = [ids.initiator, ids.agent].concat();
        assert_eq!(output, [&import[..], b"\0\0\0\x21\x03", &pair].concat());

        for (hello, kind) in [
            (&b"\0\0\0\x06XFER\x02\x05"[..], io::ErrorKind::Unsupported),
            (b"\0\0\0\x07XFER\x01\x41\0", io::ErrorKind::InvalidData),
        ] {
            let (result, output) = serve(hello);
            assert_eq!(result.unwrap_err().kind(), kind);
            assert_eq!(output, b"\0\0\0\x06XFER\x01\x01");
        }
        let (result, output) = serve(&[HELLO, b"\0\x01\0\x01"].concat());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(output, HELLO);
        Ok(())
    }

    #[test]
    fn agent_and_index_directories_must_exist_and_be_private_independently() {
        use super::super::{ProfileError, ProfileLocation, ProfilePath};

        let scratch = Scratch::new("agent-directory");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let account = Account::current().unwrap();
        let open = || ProfilePath::open_path(path).unwrap().open_agent(&account);
        let open_index = || ProfilePath::open_path(path).unwrap().open_index(&account);
        let index = path.join(".xfer");
        assert!(matches!(open(), Err(ProfileError::MissingAgentDirectory)));
        let leaf = path.join(".xfer-agent");
        assert!(!leaf.try_exists().unwrap());

        let made = Command::new("cmd")
            .current_dir(path)
            .args(["/D", "/C", "mklink", "/J", ".xfer-agent", "dir"])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert!(matches!(
            open(),
            Err(ProfileError::Open(ProfileLocation::AgentDirectory, _))
        ));
        fs::remove_dir(&leaf).unwrap();

        let alias = path.join(".XFER-AGENT");
        fs::create_dir(&alias).unwrap();
        set_acl(&alias, "");
        assert!(
            matches!(open(), Err(ProfileError::Open(ProfileLocation::AgentDirectory, error))
            if error.kind() == io::ErrorKind::Unsupported)
        );
        fs::remove_dir(alias).unwrap();
        fs::create_dir(&leaf).unwrap();
        for extra in ["(A;;FA;;;BA)", "(A;;FR;;;BU)"] {
            set_acl(&leaf, extra);
            assert!(
                matches!(open(), Err(ProfileError::Acl(ProfileLocation::AgentDirectory, error))
                if error.kind() == io::ErrorKind::PermissionDenied)
            );
        }
        set_acl(&leaf, "");
        let chain = open().unwrap();
        crate::windows_acl::require_private_acl(chain.agent_directory(), &account).unwrap();
        assert!(matches!(
            open_index(),
            Err(ProfileError::MissingIndexDirectory)
        ));
        assert!(!index.try_exists().unwrap());
        for directory in [path, &leaf] {
            assert_eq!(
                open_with(directory, DELETE).unwrap_err().raw_os_error(),
                Some(ERROR_SHARING_VIOLATION)
            );
        }
        drop(chain);
        open_with(&leaf, DELETE).unwrap();

        fs::write(&index, b"occupied").unwrap();
        assert!(matches!(
            open_index(),
            Err(ProfileError::Open(ProfileLocation::IndexDirectory, _))
        ));
        fs::remove_file(&index).unwrap();
        fs::create_dir(&index).unwrap();
        set_acl(&index, "(A;;FR;;;BU)");
        assert!(
            matches!(open_index(), Err(ProfileError::Acl(ProfileLocation::IndexDirectory, error))
            if error.kind() == io::ErrorKind::PermissionDenied)
        );
        set_acl(&index, "");
        fs::remove_dir(&leaf).unwrap();
        let held = open_index().unwrap();
        crate::windows_acl::require_private_acl(held.index_directory(), &account).unwrap();
        assert!(matches!(open(), Err(ProfileError::MissingAgentDirectory)));
        for directory in [path, &index] {
            assert_eq!(
                open_with(directory, DELETE).unwrap_err().raw_os_error(),
                Some(ERROR_SHARING_VIOLATION)
            );
        }

        let name = format!("principals-{}", blake3::hash(b"lab"));
        let principals = |alias: &str| held.push_principals(&account, alias);
        let error = || principals("lab").err().map(|error| error.kind());
        assert!(principals("lab").unwrap().is_none());
        let pair = [[1; 16], [2; 16]].concat();
        create_private_file(held.index_directory(), &name, &account)
            .unwrap()
            .write_all(&pair)
            .unwrap();
        let ids = principals("lab").unwrap().unwrap();
        assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
        assert!(principals("Lab").unwrap().is_none());
        let file = index.join(&name);
        fs::write(&file, [1; 32]).unwrap();
        assert_eq!(error(), Some(io::ErrorKind::InvalidData));
        fs::write(&file, &pair).unwrap();
        set_acl(&file, "(A;;FR;;;BU)");
        assert_eq!(error(), Some(io::ErrorKind::PermissionDenied));
        set_acl(&file, "");
        assert!(principals("lab").unwrap().is_some());
        set_acl(&index, "(A;;FR;;;BU)");
        assert_eq!(error(), Some(io::ErrorKind::PermissionDenied));
        set_acl(&index, "");

        let name = format!("job-{}", blake3::hash(b"push"));
        drop(create_private_file(held.index_directory(), &name, &account).unwrap());
        let mut job = held.lock_job(&account, b"push").unwrap().unwrap();
        for changed in [&index.join(name), &index] {
            set_acl(changed, "(A;;FR;;;BU)");
            assert!(matches!(job.io(), Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
            assert_eq!(
                job.sync_all().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            set_acl(changed, "");
            job.io().unwrap().write_all(b"ok").unwrap();
            job.sync_all().unwrap();
        }
        drop(job);
        drop(held);
        open_with(&index, DELETE).unwrap();
    }

    #[test]
    fn profile_chain_locates_missing_directory() {
        use super::super::{ProfileError, ProfileLocation, ProfilePath};

        let scratch = Scratch::new("missing-profile");
        let canonical = scratch.0.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let missing = path.join("missing");
        assert!(matches!(
            ProfilePath::open_path(&missing),
            Err(ProfileError::Open(ProfileLocation::Profile, error))
                if error.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            ProfilePath::open_path(&missing.join("profile")),
            Err(ProfileError::Open(ProfileLocation::Ancestor(depth), error))
                if depth == missing.components().count() - 2 && error.kind() == io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn profile_chain_holds_ancestors_and_leaf_until_drop() {
        let scratch = Scratch::new("profile");
        let leaf = scratch.0.join("dir");
        let canonical = leaf.canonicalize().unwrap();
        let path = Path::new(canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let chain = super::super::ProfilePath::open_path(path).unwrap();
        assert_eq!(chain.ancestors().count(), path.iter().count() - 2);
        let account = Account::current().unwrap();
        for handle in chain.ancestors().chain([chain.profile()]) {
            if let Err(error) = crate::windows_acl::require_private_acl(handle, &account) {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(error.raw_os_error(), None);
            }
        }
        let mut file = open_child(chain.profile(), "file.txt", ChildKind::File).unwrap();
        let mut contents = String::new();
        file.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "contents");
        drop(file);
        for directory in [&scratch.0, &leaf] {
            let error = open_with(directory, DELETE).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        }
        drop(chain);
        for directory in [&scratch.0, &leaf] {
            open_with(directory, DELETE).unwrap();
        }
    }

    #[test]
    fn open_from_volume_guid_root() {
        let system = std::env::var("SystemRoot").unwrap();
        let (drive, path) = system.split_once(r":\").unwrap();
        let root = crate::windows_volume::VolumeRoot::open(drive.as_bytes()[0]).unwrap();
        let first = path.split('\\').next().unwrap();
        let exact = fs::read_dir(format!(r"{drive}:\"))
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .find(|name| name.eq_ignore_ascii_case(first))
            .unwrap();
        let dir = open_child(root.as_handle(), &exact, ChildKind::Directory).unwrap();
        assert!(dir.metadata().unwrap().is_dir());
        for alias in [exact.to_ascii_uppercase(), exact.to_ascii_lowercase()] {
            if alias != exact {
                let error = open_child(root.as_handle(), &alias, ChildKind::Directory).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{alias}");
            }
        }
    }

    #[test]
    fn open_one_component_at_a_time_for_reading() {
        let scratch = Scratch::new("open");
        let root = scratch.open();
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        assert!(dir.metadata().unwrap().is_dir());
        let mut file = open_child(dir.as_handle(), "file.txt", ChildKind::File).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "contents");
        assert!(file.write_all(b"x").is_err(), "opened with write access");
    }

    #[test]
    fn refuse_anything_but_one_component_before_opening() {
        let scratch = Scratch::new("names");
        let root = scratch.open();
        assert!(open_with(&scratch.0.join("dir").join("file.txt"), 0x80).is_ok());
        for name in ["", ".", "..", r"dir\file.txt", "dir/file.txt", "dir:x"] {
            for kind in [ChildKind::Directory, ChildKind::File, ChildKind::Source] {
                let error = open_child(root.as_handle(), name, kind).unwrap_err();
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidInput,
                    "{name:?} {kind:?}"
                );
            }
        }
    }

    #[test]
    fn refuse_the_other_type_and_missing_names() {
        let scratch = Scratch::new("type");
        let root = scratch.open();
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        for (parent, name, kind, other) in [
            (&root, "dir", ChildKind::Directory, ChildKind::File),
            (&root, "dir", ChildKind::Directory, ChildKind::Source),
            (&dir, "file.txt", ChildKind::File, ChildKind::Directory),
        ] {
            assert!(open_child(parent.as_handle(), name, kind).is_ok());
            assert!(
                open_child(parent.as_handle(), name, other).is_err(),
                "{name}"
            );
        }
        let error = open_child(root.as_handle(), "missing", ChildKind::File).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn source_stamp_tracks_changes_across_reopens() {
        let scratch = Scratch::new("source-stamp");
        let root = scratch.open();
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        let open_source = || open_child(dir.as_handle(), "file.txt", ChildKind::Source).unwrap();
        let reopen_stamp = || SourceStamp::read(open_source().as_handle()).unwrap();
        let source = open_source();
        let original = SourceStamp::read(source.as_handle()).unwrap();
        assert_eq!(original.size(), 8);
        assert_eq!(original, reopen_stamp());
        drop(source);

        let path = scratch.0.join("dir").join("file.txt");
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        writer.set_modified(std::time::UNIX_EPOCH).unwrap();
        drop(writer);
        assert_ne!(original, reopen_stamp());
        fs::write(path, b"short").unwrap();
        assert_eq!(reopen_stamp().size(), 5);
        let error = SourceStamp::read(dir.as_handle()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn hold_sources_without_write_sharing() {
        let scratch = Scratch::new("source");
        let root = scratch.open();
        let path = scratch.0.join("dir").join("file.txt");
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        let file = open_child(dir.as_handle(), "file.txt", ChildKind::File).unwrap();
        let writer = open_with(&path, FILE_WRITE_DATA).expect("files share writing");
        drop(file);
        let error = open_child(dir.as_handle(), "file.txt", ChildKind::Source).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        drop(writer);

        let mut source = open_child(dir.as_handle(), "file.txt", ChildKind::Source).unwrap();
        let reader = open_child(dir.as_handle(), "file.txt", ChildKind::Source).unwrap();
        for access in [FILE_WRITE_DATA, DELETE] {
            let error = open_with(&path, access).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION),
                "{access:#x}"
            );
        }
        let mut text = String::new();
        source.read_to_string(&mut text).unwrap();
        assert_eq!(text, "contents");
        assert!(source.write_all(b"x").is_err(), "opened with write access");
        drop(source);
        drop(reader);
        open_with(&path, FILE_WRITE_DATA).unwrap();
    }

    #[test]
    fn hold_children_without_delete_sharing() {
        let scratch = Scratch::new("share");
        let root = scratch.open();
        let dir_path = scratch.0.join("dir");
        let file_path = dir_path.join("file.txt");
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        let file = open_child(dir.as_handle(), "file.txt", ChildKind::File).unwrap();
        for path in [&dir_path, &file_path] {
            let error = open_with(path, DELETE).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION),
                "{path:?}"
            );
        }
        drop(file);
        fs::remove_file(&file_path).unwrap();
        drop(dir);
        fs::remove_dir(&dir_path).unwrap();
    }

    #[test]
    fn refuse_case_aliases_of_existing_names() {
        let scratch = Scratch::new("alias");
        let root = scratch.open();
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        for (parent, alias, kind, path) in [
            (&root, "DIR", ChildKind::Directory, scratch.0.join("DIR")),
            (&root, "Dir", ChildKind::Directory, scratch.0.join("Dir")),
            (
                &dir,
                "FILE.TXT",
                ChildKind::File,
                scratch.0.join("dir").join("FILE.TXT"),
            ),
            (
                &dir,
                "File.txt",
                ChildKind::File,
                scratch.0.join("dir").join("File.txt"),
            ),
        ] {
            assert!(fs::metadata(&path).is_ok(), "{path:?} does not resolve");
            let error = open_child(parent.as_handle(), alias, kind).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{alias}");
        }
    }

    #[test]
    fn refuse_short_name_aliases() {
        let scratch = Scratch::new("short");
        let long_dir = scratch.0.join("long directory name");
        let long_file = scratch.0.join("long file name.txt");
        fs::create_dir(&long_dir).unwrap();
        fs::write(&long_file, b"long").unwrap();
        let root = scratch.open();
        for (path, kind) in [
            (&long_dir, ChildKind::Directory),
            (&long_file, ChildKind::File),
        ] {
            let long = path.file_name().unwrap().to_str().unwrap();
            assert!(open_child(root.as_handle(), long, kind).is_ok(), "{long}");
            let short = short_leaf(path);
            if short == long {
                writeln!(
                    io::stderr().lock(),
                    "gap: the volume gave {path:?} no 8.3 name"
                )
                .unwrap();
                continue;
            }
            assert!(fs::metadata(scratch.0.join(&short)).is_ok(), "{short}");
            let error = open_child(root.as_handle(), &short, kind).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{short}");
        }
    }

    #[test]
    fn find_exact_names_listed_after_several_batches() {
        let scratch = Scratch::new("batches");
        let filler = "f".repeat(200);
        for index in 0..300 {
            fs::write(
                scratch.0.join("dir").join(format!("{filler}{index:03}")),
                b"",
            )
            .unwrap();
        }
        fs::write(scratch.0.join("dir").join("zz-last.txt"), b"last").unwrap();
        let root = scratch.open();
        let dir = open_child(root.as_handle(), "dir", ChildKind::Directory).unwrap();
        let mut file = open_child(dir.as_handle(), "zz-last.txt", ChildKind::File).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "last");
        let error = open_child(dir.as_handle(), "ZZ-LAST.TXT", ChildKind::File).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn refuse_case_sensitive_directories_as_children_and_parents() {
        let scratch = Scratch::new("case");
        let path = scratch.0.join("sensitive");
        fs::create_dir(&path).unwrap();
        let root = scratch.open();
        open_child(root.as_handle(), "sensitive", ChildKind::Directory).unwrap();

        let enable = Command::new("fsutil.exe")
            .args(["file", "setCaseSensitiveInfo"])
            .arg(&path)
            .arg("enable")
            .output()
            .unwrap();
        if !enable.status.success() {
            writeln!(
                io::stderr().lock(),
                "gap: cannot enable case sensitivity: {enable:?}"
            )
            .unwrap();
            return;
        }
        fs::write(path.join("item"), b"lower").unwrap();
        fs::write(path.join("ITEM"), b"upper").unwrap();
        assert_eq!(fs::read(path.join("item")).unwrap(), b"lower");
        assert_eq!(fs::read(path.join("ITEM")).unwrap(), b"upper");

        let dir = open_with(&path, DIRECTORY_ACCESS).unwrap();
        for (parent, name, kind) in [
            (&root, "sensitive", ChildKind::Directory),
            (&dir, "item", ChildKind::File),
        ] {
            let error = open_child(parent.as_handle(), name, kind).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{name}");
        }
    }

    #[test]
    fn refuse_junctions_and_symlinks() {
        let scratch = Scratch::new("links");
        let dir = scratch.0.join("dir");
        let junction = scratch.0.join("junction");
        let made = Command::new("cmd")
            .current_dir(&scratch.0)
            .args(["/D", "/C", "mklink", "/J", "junction", "dir"])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert_eq!(fs::read(junction.join("file.txt")).unwrap(), b"contents");
        let root = scratch.open();
        assert!(open_child(root.as_handle(), "dir", ChildKind::Directory).is_ok());
        assert!(open_child(root.as_handle(), "junction", ChildKind::Directory).is_err());

        let moved = scratch.0.join("moved");
        fs::rename(&dir, &moved).unwrap();
        let error = open_child(root.as_handle(), "junction", ChildKind::Directory).unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::NotFound);
        fs::rename(moved, &dir).unwrap();

        let links = symlink_dir(&dir, scratch.0.join("dir-link"))
            .and_then(|()| symlink_file(dir.join("file.txt"), scratch.0.join("file-link")));
        if let Err(error) = links {
            assert_eq!(error.raw_os_error(), Some(1314), "{error}");
            writeln!(io::stderr().lock(), "gap: cannot create symlinks: {error}").unwrap();
            return;
        }
        assert_eq!(fs::read(scratch.0.join("file-link")).unwrap(), b"contents");
        assert!(open_child(root.as_handle(), "dir-link", ChildKind::Directory).is_err());
        assert!(open_child(root.as_handle(), "file-link", ChildKind::File).is_err());
    }
}
