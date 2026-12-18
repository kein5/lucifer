//! Shared transfer primitives for the sender and receiver.

#[cfg(target_os = "linux")]
pub mod agent;
pub mod chunk;
#[cfg(target_os = "linux")]
pub mod initiator;
pub mod layout;
#[cfg(target_os = "linux")]
mod linux;
pub mod manifest;
pub mod plan;
#[cfg(target_os = "linux")]
pub mod push_binding;
pub mod recovery;
pub mod sender;
