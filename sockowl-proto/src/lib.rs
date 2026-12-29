//! Wire types of sockowl.
//!
//! Each type on the wire has a name and a version (see [`Versioned`]).
//! A version only grows and its meaning never changes. Old versions are
//! read with upcasters ([`Upcast`]), pure functions from version N to
//! N+1, chained up to the current version in memory ([`ToCurrent`]).
//!
//! This crate holds only types, limits and pure conversions. No sockets,
//! no kernel code, no UI.

#![forbid(unsafe_code)]

pub mod cbor;
pub mod delta;
pub mod event;
pub mod fsm;
pub mod hello;
pub mod ledger;
pub mod limits;
pub mod local;
pub mod net;
pub mod rawstr;
pub mod stream;
pub mod version;

#[cfg(test)]
mod golden;
#[cfg(test)]
mod probe;

pub use event::{Event, Hash, StreamId};
pub use rawstr::RawStr;
pub use version::{Refused, ToCurrent, Upcast, Versioned};
