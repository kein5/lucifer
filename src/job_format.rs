use crate::recovery::{
    journal::header,
    reconcile::{Binding, Direction},
};
use std::io::{self, Read};

const MAGIC: &[u8] = b"XFERJOB\x01";

pub fn copy_request(
    direction: Direction,
    absolute_local: &[u8],
    alias: &str,
    remote: &str,
) -> Vec<u8> {
    let mut request = b"LRQ1".to_vec();
    request.push(match direction {
        Direction::Push => 1,
        Direction::Pull => 2,
    });
    for field in [absolute_local, alias.as_bytes(), remote.as_bytes()] {
        request.extend((field.len() as u64).to_be_bytes());
        request.extend_from_slice(field);
    }
    request
}

#[cfg(any(windows, test))]
pub fn windows_absolute_local(
    local: &std::ffi::OsStr,
    cwd: &std::ffi::OsStr,
) -> io::Result<String> {
    use crate::windows_path::{local_parts, under_directory};
    let (drive, name) = local_parts(local).ok_or(io::ErrorKind::InvalidInput)?;
    let (drive, name) = match drive {
        Some(drive) => (drive, name.replace('\\', "/")),
        None => under_directory(cwd, name).ok_or(io::ErrorKind::InvalidInput)?,
    };
    Ok(format!(
        "{}:/{name}",
        char::from(drive.to_ascii_uppercase())
    ))
}

/// Capture the absolute path once per invocation for LRQ1, the local open and SRCE.
/// Only `plan` opens the source.
#[cfg(any(windows, test))]
pub struct WindowsPushSource {
    absolute: String,
}

#[cfg(any(windows, test))]
impl WindowsPushSource {
    pub fn resolve(local: &std::ffi::OsStr, cwd: &std::ffi::OsStr) -> io::Result<Self> {
        windows_absolute_local(local, cwd).map(|absolute| Self { absolute })
    }

    pub fn source_id(&self) -> [u8; 32] {
        crate::push_binding::source_id(self.absolute.as_bytes())
    }

    pub fn request(&self, alias: &str, remote: &str) -> Vec<u8> {
        copy_request(Direction::Push, self.absolute.as_bytes(), alias, remote)
    }

    #[cfg(windows)]
    pub fn plan(
        &self,
        expected: Option<&crate::manifest::Digest>,
    ) -> Result<crate::sender::windows::RootedSource<'static>, crate::sender::windows::Error> {
        let path = std::path::Path::new(&self.absolute);
        crate::sender::windows::RootedSource::plan_local(path, expected)
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn initiate_transfer(
        &self,
        attempt: crate::recovery::checkpoint::batch::Attempt,
        principals: crate::push_binding::Principals<'_>,
        remote: &str,
        expected: Option<crate::manifest::Digest>,
        input: &mut impl Read,
        output: &mut impl io::Write,
    ) -> io::Result<crate::push_binding::PushBinding> {
        crate::control::initiate_push(input, output, attempt, Retry::Transfer, remote, expected)?;
        let source = self.absolute.as_bytes();
        crate::push_binding::initiate(attempt, principals, source, input, output)
    }
}

/// Capture the absolute destination once per invocation for LRQ1 and the local open.
#[cfg(any(windows, test))]
pub struct WindowsPullDestination {
    absolute: String,
}

#[cfg(any(windows, test))]
impl WindowsPullDestination {
    pub fn resolve(local: &std::ffi::OsStr, cwd: &std::ffi::OsStr) -> io::Result<Self> {
        windows_absolute_local(local, cwd).map(|absolute| Self { absolute })
    }

    pub fn path(&self) -> &std::path::Path {
        std::path::Path::new(&self.absolute)
    }

    pub fn request(&self, alias: &str, remote: &str) -> Vec<u8> {
        copy_request(Direction::Pull, self.absolute.as_bytes(), alias, remote)
    }
}

pub fn record(id: [u8; 16], request: &[u8]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(id);
    bytes.extend((request.len() as u64).to_be_bytes());
    bytes.extend(request);
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    bytes
}

pub fn read_id(index: &mut impl Read, request: &[u8]) -> io::Result<[u8; 16]> {
    let mut header = [0; MAGIC.len()];
    let mut id = [0; 16];
    index.read_exact(&mut header)?;
    index.read_exact(&mut id)?;
    let expected = record(id, request);
    let mut tail = Vec::new();
    let body = &expected[header.len() + id.len()..];
    index.take(body.len() as u64).read_to_end(&mut tail)?;
    if header != MAGIC || tail != body {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(id)
}

pub enum JobState {
    Requested,
    Planned(Vec<u8>),
    Started(Vec<u8>),
}

/// How a retry continues before connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    /// No receiver may have acted. Send a new transfer request.
    Transfer,
    /// The receiver may have acted. Query the saved job before any resend.
    Query,
}

pub fn start_record(plan: &[u8]) -> [u8; blake3::OUT_LEN] {
    blake3::derive_key("lucifer xfer pending job start v1", plan)
}

impl JobState {
    /// Compare the saved binding with the authenticated request before using the plan.
    pub fn plan(&self) -> io::Result<Option<header::Header<'_>>> {
        match self {
            Self::Requested => Ok(None),
            Self::Planned(plan) | Self::Started(plan) => header::decode(plan).map(Some),
        }
    }

    /// Return `AlreadyExists` before connecting if the saved hash differs in presence or value.
    pub fn retry(&self, expected: Option<crate::manifest::Digest>) -> io::Result<Retry> {
        if self
            .plan()?
            .is_some_and(|plan| plan.binding.expected != expected)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(match self {
            Self::Requested | Self::Planned(_) => Retry::Transfer,
            Self::Started(_) => Retry::Query,
        })
    }

    pub fn read(index: &mut impl Read, job: u128) -> io::Result<Self> {
        let mut bytes = Vec::new();
        index
            .take((header::MAX_HEADER + blake3::OUT_LEN + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() {
            return Ok(Self::Requested);
        }
        let saved = header::decode(&bytes)?;
        if saved.binding.job != job {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = saved.consumed;
        let (plan, tail) = bytes.split_at(len);
        if tail.is_empty() {
            return Ok(Self::Planned(bytes));
        }
        if tail != start_record(plan) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.truncate(len);
        Ok(Self::Started(bytes))
    }

    /// Refuse what [`Self::save_plan`] would refuse without touching the index.
    pub fn check_plan(&self, job: u128, binding: &Binding, canonical: &[u8]) -> io::Result<()> {
        if binding.job != job {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match self {
            Self::Planned(saved) | Self::Started(saved)
                if *saved != header::encode(binding, canonical)? =>
            {
                Err(io::ErrorKind::AlreadyExists.into())
            }
            _ => Ok(()),
        }
    }

    /// Recheck the locked index on every call to `persist`. For `Some`, also
    /// append the bytes, sync and recheck before returning success.
    /// Reopen the job after any persistence error.
    pub fn save_plan(
        &mut self,
        job: u128,
        binding: &Binding,
        canonical: &[u8],
        persist: impl FnOnce(Option<&[u8]>) -> io::Result<()>,
    ) -> io::Result<()> {
        if binding.job != job {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let plan = header::encode(binding, canonical)?;
        match self {
            Self::Requested => {
                persist(Some(&plan))?;
                *self = Self::Planned(plan);
            }
            Self::Planned(saved) | Self::Started(saved) => {
                persist(None)?;
                if saved != &plan {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
            }
        }
        Ok(())
    }

    /// In `append`, recheck the locked index before writing, then append,
    /// sync and recheck it again. Reopen the job after any persistence error.
    pub fn record_start(&mut self, append: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let plan = match self {
            Self::Requested => return Err(io::ErrorKind::InvalidInput.into()),
            Self::Started(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Self::Planned(plan) => plan,
        };
        append(&start_record(plan))?;
        *self = Self::Started(std::mem::take(plan));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn windows_push_binds_the_requested_absolute_path_only_after_acceptance() {
        use crate::{push_binding::Principals, recovery::checkpoint::batch::Attempt};

        let push = WindowsPushSource::resolve(r".\猫".as_ref(), r"d:\a".as_ref()).unwrap();
        let request = push.request("h", "in");
        let attempt = Attempt { job: 1, nonce: 2 };
        let principals = Principals {
            initiator: b"client",
            agent: b"server",
        };
        let hello = b"\0\0\0\x06XFER\x01\x25";
        let mut identity = attempt.job.to_be_bytes().to_vec();
        identity.extend(attempt.nonce.to_be_bytes());
        identity.extend(1u64.to_be_bytes());

        let mut sent = hello.to_vec();
        sent.extend(75u32.to_be_bytes());
        sent.extend(&identity);
        sent.push(1);
        sent.extend([9; 32]);
        sent.extend(b"in");

        let mut reply = hello.to_vec();
        reply.extend(41u32.to_be_bytes());
        reply.extend(&identity);
        reply.push(12);
        let mut output = Vec::new();
        let exchange = |mut input: &[u8], output: &mut Vec<u8>| {
            push.initiate_transfer(attempt, principals, "in", Some([9; 32]), &mut input, output)
        };
        let Err(error) = exchange(&reply, &mut output) else {
            panic!("accepted a missing destination parent");
        };
        assert!(crate::control::refusal(&error).is_some());
        assert_eq!(output, sent);

        *reply.last_mut().unwrap() = 0;
        reply.extend(60u32.to_be_bytes());
        reply.extend(&identity);
        reply.extend(b"PRNT");
        reply.extend([7; 16]);
        output.clear();
        let binding = exchange(&reply, &mut output).unwrap();
        let output = output.strip_prefix(sent.as_slice()).unwrap();
        assert_eq!(&output[4..44], identity);
        assert_eq!(request[4], 1);
        let len = u64::from_be_bytes(request[5..13].try_into().unwrap()) as usize;
        let requested = &request[13..13 + len];
        assert_eq!(requested, "D:/a/猫".as_bytes());
        assert_eq!(&output[44..48], b"SRCE");
        assert_eq!(
            output[48..80],
            blake3::derive_key("lucifer xfer push source v1", requested)
        );
        assert_eq!(binding.parent, [7; 16]);
        assert_eq!(push.source_id(), binding.source);
        assert_eq!(binding.source, output[48..80]);
    }

    #[test]
    fn windows_retries_use_the_same_absolute_utf8_request() {
        let expected =
            b"LRQ1\x02\0\0\0\0\0\0\0\x08D:/a/\xe7\x8c\xab\0\0\0\0\0\0\0\x01h\0\0\0\0\0\0\0\x02in";
        for local in [r"d:\a\猫", "D:/a/猫", r".\猫"] {
            let pull = WindowsPullDestination::resolve(local.as_ref(), r"d:\a".as_ref()).unwrap();
            assert_eq!(pull.path(), std::path::Path::new("D:/a/猫"));
            assert_eq!(pull.request("h", "in"), expected);
            let push = WindowsPushSource::resolve(local.as_ref(), r"d:\a".as_ref()).unwrap();
            let mut pushed = expected.to_vec();
            pushed[4] = 1;
            assert_eq!(push.request("h", "in"), pushed);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_push_opens_the_path_under_the_captured_directory() {
        use crate::{recovery::checkpoint::batch::Attempt, sender::windows::Error};
        let src = std::env::current_dir().unwrap().join("src");
        let push =
            WindowsPushSource::resolve(r".\job_format.rs".as_ref(), src.as_os_str()).unwrap();
        let expected = blake3::hash(include_bytes!("job_format.rs"));
        let source = push.plan(Some(expected.as_bytes())).unwrap();
        let attempt = Attempt { job: 1, nonce: 2 };
        assert!(source.transfer(attempt, |_| Ok(())).unwrap().attempt == attempt);
        let missing = WindowsPushSource::resolve(r".\missing".as_ref(), src.as_os_str()).unwrap();
        assert!(matches!(
            missing.plan(None),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
    }
}
