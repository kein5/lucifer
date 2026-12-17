//! Shared transfer primitives for the sender and receiver.

pub mod chunk;
pub mod layout;
#[cfg(target_os = "linux")]
mod linux;
pub mod manifest;
pub mod plan;
pub mod recovery;
pub mod sender;
