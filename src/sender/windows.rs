pub use super::SourceError as Error;
use super::{Attempt, Sender};
use crate::{
    layout::Layout,
    manifest::Digest,
    plan,
    recovery::checkpoint::SourceConfirmation,
    windows_path,
    windows_volume::{ChildKind, SourceStamp, open_child},
};
use std::{
    fs::File,
    io,
    os::windows::io::{AsHandle, BorrowedHandle},
};

/// Keep every directory open to deny delete sharing through confirmation.
pub struct RootedSource<'a> {
    root: BorrowedHandle<'a>,
    name: &'a str,
    _ancestors: Vec<File>,
    file: File,
    before: SourceStamp,
    encoded: Vec<u8>,
}

fn walk(root: BorrowedHandle<'_>, name: &str) -> io::Result<(Vec<File>, File)> {
    let mut ancestors: Vec<File> = Vec::new();
    let mut parts = name.split('/');
    let leaf = parts.next_back().unwrap();
    for part in parts {
        let parent = ancestors.last().map_or(root, AsHandle::as_handle);
        ancestors.push(open_child(parent, part, ChildKind::Directory)?);
    }
    let parent = ancestors.last().map_or(root, AsHandle::as_handle);
    let file = open_child(parent, leaf, ChildKind::Source)?;
    Ok((ancestors, file))
}

fn check(before: &SourceStamp, file: &File) -> Result<(), Error> {
    if *before != SourceStamp::read(file.as_handle()).map_err(Error::Io)? {
        return Err(Error::Changed);
    }
    Ok(())
}

impl<'a> RootedSource<'a> {
    /// The caller authorizes the root and must keep the source immutable.
    pub fn plan(
        root: BorrowedHandle<'a>,
        name: &'a str,
        expected: Option<&Digest>,
    ) -> Result<Self, Error> {
        if !windows_path::wire(name) {
            return Err(Error::Unsupported);
        }
        let (ancestors, mut file) = walk(root, name).map_err(Error::Io)?;
        let before = SourceStamp::read(file.as_handle()).map_err(Error::Io)?;
        let layout = Layout::new(before.size()).ok_or(Error::Unsupported)?;
        let encoded = plan::plan(&mut file, layout, expected).map_err(Error::Plan)?;
        check(&before, &file)?;
        Ok(Self {
            root,
            name,
            _ancestors: ancestors,
            file,
            before,
            encoded,
        })
    }

    pub fn canonical(&self) -> &[u8] {
        &self.encoded
    }

    pub fn transfer(
        mut self,
        attempt: Attempt,
        send: impl FnOnce(&mut Sender<'_, File>) -> Result<(), super::Error>,
    ) -> Result<SourceConfirmation, Error> {
        super::transfer_planned(&mut self.file, &self.encoded, attempt, send, |file| {
            check(&self.before, file)?;
            let (_ancestors, fresh) = walk(self.root, self.name).map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => Error::Changed,
                _ => Error::Io(e),
            })?;
            check(&self.before, &fresh)
        })
    }
}
