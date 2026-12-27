//! Fleet transport of sockowl.
//!
//! - [`handshake`]: the Noise `IK` handshake with `mac1` and a TAI64N
//!   timestamp, the timestamp store, the rate limit per source address and
//!   the session that the handshake gives.
//!
//! Frames, padding and the steady rate come in step S13. This crate does
//! no I/O and starts no threads: the caller reads and writes the bytes and
//! gives the current time.

#![forbid(unsafe_code)]

pub mod handshake;

pub use handshake::{
    Admission, HandshakeError, Incoming, Initiator, MemoryTimestampStore, RateLimiter, Responder,
    Session, StaticKey, Tai64N, TimestampStore,
};
