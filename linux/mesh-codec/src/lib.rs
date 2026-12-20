//! Offline BitChat wire formats. Decoding does not authenticate a sender.

pub mod announcement;
pub mod fragment;
pub mod frame;

pub use announcement::Announcement;
pub use frame::{Frame, MessageType, PayloadError, fingerprint, peer_id};

/// Revision of the BitChat conformance vectors used by this codec.
pub const VECTOR_COMMIT: &str = "465d963812bfa5b2ca6048054c06b1453ec6e45c";
