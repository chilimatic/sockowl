//! Client logic of sockowl that the terminal UI (`sockowl`) and the
//! desktop window (`sockowl-desktop`) share. No aya, no ratatui, no GUI
//! crate; tested without a display. See "Shared client logic" in
//! `docs/DESKTOP-UI.md`.
//!
//! - The packet code: [`decode`], [`pfilter`], [`stream`], [`packet`].
//!   The terminal UI uses it for the Capture tab.
//! - The view model over wire types, so far used by the desktop: the
//!   connection to `sockowld` ([`conn`], [`state`]) and the tables and
//!   requests of each tab ([`asks`], [`capture`], [`conns`], [`devices`],
//!   [`graph`], [`hosts`], [`learn`], [`logs`], [`procs`], [`profiles`],
//!   [`rulemenu`], [`rules`], [`usage`], with [`diff`]).

pub mod asks;
pub mod capture;
pub mod conn;
pub mod conns;
pub mod decode;
pub mod devices;
pub mod diff;
pub mod graph;
pub mod hosts;
pub mod learn;
pub mod logs;
pub mod packet;
pub mod pfilter;
pub mod procs;
pub mod profiles;
pub mod rulemenu;
pub mod rules;
pub mod state;
pub mod stream;
#[cfg(any(test, feature = "test-util"))]
pub mod testdata;
pub mod usage;
