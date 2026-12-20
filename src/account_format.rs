//! Decode account files after the caller checks ownership and permissions.

use std::io::{self, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Serve pulls only.
    Read,
    /// Receive pushes only.
    Create,
    ReadCreate,
}

impl Access {
    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::ReadCreate => "read-create",
        }
    }

    pub fn read(file: impl Read) -> io::Result<Self> {
        let mut policy = Vec::new();
        file.take(b"read-create\n".len() as u64 + 1)
            .read_to_end(&mut policy)?;
        match policy.as_slice() {
            b"read\n" => Ok(Self::Read),
            b"create\n" => Ok(Self::Create),
            b"read-create\n" => Ok(Self::ReadCreate),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

pub struct PushPrincipals {
    pub initiator: [u8; 16],
    pub agent: [u8; 16],
}

impl PushPrincipals {
    pub fn read(file: impl Read) -> io::Result<Self> {
        let mut raw = Vec::new();
        file.take(33).read_to_end(&mut raw)?;
        Self::decode(&raw)
    }

    pub(crate) fn decode(raw: &[u8]) -> io::Result<Self> {
        let ([initiator, agent], []) = raw.as_chunks::<16>() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let principals = Self {
            initiator: *initiator,
            agent: *agent,
        };
        if principals.initiator == [0; 16]
            || principals.agent == [0; 16]
            || principals.initiator == principals.agent
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(principals)
    }
}
