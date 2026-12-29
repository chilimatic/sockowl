//! Fleet transport of sockowl.
//!
//! - [`handshake`]: the Noise `IK` handshake with `mac1` and a TAI64N
//!   timestamp, the timestamp store, the rate limit per source address and
//!   the session that the handshake gives.
//! - [`frame`]: the frame format inside a transport message and the length
//!   prefix of every message on the TCP stream.
//! - [`pad`]: the padding size classes.
//! - [`filestore`]: a timestamp store in one file, shared under `flock`
//!   by the processes that use one Noise key.
//! - [`session`]: the message layer of one session (steady rate,
//!   keepalive, limits, lifetime and rekey) and the sessions per member.
//!
//! This crate does
//! no network I/O and starts no threads: the caller reads and writes the
//! bytes and gives the current time. Only [`filestore`] reads and writes a
//! file.

#![forbid(unsafe_code)]

pub mod filestore;
pub mod frame;
pub mod handshake;
pub mod pad;
pub mod session;

pub use filestore::FileTimestampStore;
pub use frame::{FrameError, StreamReader};
pub use handshake::{
    Admission, HandshakeError, Incoming, Initiator, MemoryTimestampStore, RateLimiter, Responder,
    Session, StaticKey, Tai64N, TimestampStore,
};
pub use pad::SizeClasses;
pub use session::{Channel, MemberSessions, SessionId, Settings};
