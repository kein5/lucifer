use crate::{
    windows_account::Account,
    windows_acl::require_private_acl,
    windows_volume::{ChildKind, open_private_child},
};
use std::{fs::File, io, os::windows::io::AsHandle};

/// Supply a verified local NTFS directory with list access and READ_CONTROL.
/// Keep its ancestors open and do not share the directory's enumeration cursor.
pub fn read_record(
    directory: &File,
    account: &Account,
    name: &str,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    let parent = directory.as_handle();
    require_private_acl(parent, account)?;
    let file = open_private_child(parent, name, ChildKind::Source, account)?;
    super::read_bounded(&file, max_bytes)
}
