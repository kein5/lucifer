pub use super::SourceError as Error;
pub use super::stdio::StdioError;
use super::{Attempt, Sender};
use crate::{
    layout::Layout,
    manifest::Digest,
    plan,
    recovery::checkpoint::SourceConfirmation,
    windows_path,
    windows_volume::{ChildKind, SourceStamp, VolumeRoot, open_child},
};
use std::{
    fs::File,
    io,
    os::windows::io::{AsHandle, BorrowedHandle},
    path::Path,
};

enum Anchor<'a> {
    Borrowed(BorrowedHandle<'a>),
    Owned(VolumeRoot),
}

impl AsHandle for Anchor<'_> {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        match self {
            Self::Borrowed(root) => *root,
            Self::Owned(root) => root.as_handle(),
        }
    }
}

/// Every directory stays open to deny delete sharing.
struct Opened<'a> {
    root: Anchor<'a>,
    name: String,
    _ancestors: Vec<File>,
    file: File,
    before: SourceStamp,
    layout: Layout,
}

impl Opened<'static> {
    fn local(path: &Path) -> Result<Self, Error> {
        let (drive, name) = windows_path::resolve_local(path)
            .map_err(Error::Io)?
            .ok_or(Error::Unsupported)?;
        let root = VolumeRoot::open(drive).map_err(Error::Io)?;
        Self::open(Anchor::Owned(root), name)
    }
}

impl<'a> Opened<'a> {
    fn wire(root: BorrowedHandle<'a>, name: &str) -> Result<Self, Error> {
        if !windows_path::wire(name) {
            return Err(Error::Unsupported);
        }
        Self::open(Anchor::Borrowed(root), name.to_owned())
    }

    fn open(root: Anchor<'a>, name: String) -> Result<Self, Error> {
        let (ancestors, file) = walk(root.as_handle(), &name).map_err(Error::Io)?;
        let before = SourceStamp::read(file.as_handle()).map_err(Error::Io)?;
        let layout = Layout::new(before.size()).ok_or(Error::Unsupported)?;
        Ok(Self {
            root,
            name,
            _ancestors: ancestors,
            file,
            before,
            layout,
        })
    }
}

/// Keep the opened source and its directories through confirmation.
pub struct RootedSource<'a> {
    source: Opened<'a>,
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

impl RootedSource<'static> {
    /// Resolve a local push once and keep its volume open through confirmation.
    pub fn plan_local(path: &Path, expected: Option<&Digest>) -> Result<Self, Error> {
        Self::resolve(Opened::local(path)?, expected, |_| Ok(()))
    }

    /// Check a local push source like [`Self::plan_local`] without reading it.
    /// Plan the source again when starting the transfer.
    pub fn inspect_local(path: &Path) -> Result<Layout, Error> {
        Ok(Opened::local(path)?.layout)
    }
}

impl<'a> RootedSource<'a> {
    /// The caller authorizes the root and must keep the source immutable.
    pub fn plan(
        root: BorrowedHandle<'a>,
        name: &str,
        expected: Option<&Digest>,
    ) -> Result<Self, Error> {
        Self::plan_with_progress(root, name, expected, |_| Ok(()))
    }

    pub(crate) fn plan_with_progress(
        root: BorrowedHandle<'a>,
        name: &str,
        expected: Option<&Digest>,
        worked: impl FnMut(u64) -> io::Result<()>,
    ) -> Result<Self, Error> {
        Self::resolve(Opened::wire(root, name)?, expected, worked)
    }

    /// Authorize the root before inspection. Plan again before transfer.
    pub fn inspect(root: BorrowedHandle<'_>, name: &str) -> Result<Layout, Error> {
        Ok(Opened::wire(root, name)?.layout)
    }

    fn resolve(
        mut source: Opened<'a>,
        expected: Option<&Digest>,
        worked: impl FnMut(u64) -> io::Result<()>,
    ) -> Result<Self, Error> {
        let encoded = plan::plan_with_progress(&mut source.file, source.layout, expected, worked)
            .map_err(Error::Plan)?;
        check(&source.before, &source.file)?;
        Ok(Self { source, encoded })
    }

    pub fn canonical(&self) -> &[u8] {
        &self.encoded
    }

    pub(crate) fn layout(&self) -> Layout {
        self.source.layout
    }

    pub fn transfer(
        mut self,
        attempt: Attempt,
        send: impl FnOnce(&mut Sender<'_, File>) -> Result<(), super::Error>,
    ) -> Result<SourceConfirmation, Error> {
        let Opened {
            root,
            name,
            file,
            before,
            ..
        } = &mut self.source;
        super::transfer_planned(file, &self.encoded, attempt, send, |file| {
            check(before, file)?;
            let (_ancestors, fresh) = walk(root.as_handle(), name).map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => Error::Changed,
                _ => Error::Io(e),
            })?;
            check(before, &fresh)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_sources_confirm_from_drive_and_working_directory() {
        let cwd = std::env::current_dir().unwrap();
        let expected = blake3::hash(include_bytes!("../../Cargo.toml"));
        let attempt = Attempt { job: 1, nonce: 2 };
        for path in [cwd.join("Cargo.toml"), r".\Cargo.toml".into()] {
            assert!(matches!(
                RootedSource::plan_local(&path, Some(&[0; 32])),
                Err(Error::Plan(plan::Error::ExpectationMismatch))
            ));
            let source = RootedSource::plan_local(&path, Some(expected.as_bytes())).unwrap();
            let confirmed = source.transfer(attempt, |_| Ok(())).unwrap();
            assert!(confirmed.attempt == attempt);
        }
        for path in [r"src\..\Cargo.toml", r".\.\Cargo.toml", r"C:Cargo.toml"] {
            assert!(matches!(
                RootedSource::plan_local(Path::new(path), None),
                Err(Error::Unsupported)
            ));
        }
    }
}
